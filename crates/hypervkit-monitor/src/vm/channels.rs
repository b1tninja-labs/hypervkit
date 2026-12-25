//! Host-to-guest VMBus traffic: posting queued messages into the `SynIC` slots, servicing the IC and probe channels, and
//! finding the channels the guest has opened.

use super::{Hypervisor, MAX_OUTBOX, MAX_REFUSAL_LINES, Mem, Monitor, SINT, slot_kind};
use hypervkit_ic::{IcChannel, IcKind};
use hypervkit_vmbus::Host;
use hypervkit_vmbus::probe::ChannelId;
use hypervkit_vmbus_protocol::HvMessage;
use std::fmt::Write as _;
use std::sync::atomic::Ordering;

impl Monitor {
    /// Posts the message at the front of processor `vp`'s outbox to its SINT 2, if there is one. A refused post (the guest
    /// still holds the previous message in the slot) keeps it queued. `suffix` is added to the log line of a success.
    pub(crate) fn post_next(&mut self, hv: &impl Hypervisor, vp: u32, suffix: &str) -> bool {
        let Some(outbox) = usize::try_from(vp)
            .ok()
            .and_then(|at| self.outboxes.get_mut(at))
        else {
            return false;
        };
        let Some(message) = outbox.front() else {
            return false;
        };
        match hv.post_synic_message(vp, SINT, message) {
            Ok(()) => {
                let mut line = format!("host channel message {}", slot_kind(message));
                if !suffix.is_empty() {
                    line.push(' ');
                    line.push_str(suffix);
                }
                if vp != 0 {
                    let _ = write!(line, " to vp {vp}");
                }
                self.vmbus_log.push(line);
                outbox.pop_front();
                true
            }
            Err(error) => {
                // Every refusal is counted; only the first few are written, because a retry that fails every 10 ms would
                // flood the log (and a guest can keep it failing).
                self.post_refusals += 1;
                if self.post_refusals <= MAX_REFUSAL_LINES {
                    self.vmbus_log
                        .push(format!("post to vp {vp} failed: {error:?}"));
                }
                false
            }
        }
    }

    pub(crate) fn service_channels(&mut self, hv: &impl Hypervisor) {
        let now = self.clock.now();
        if self.shutdown_flag.load(Ordering::Acquire) {
            if let Some(channel) = self
                .channels
                .iter_mut()
                .find(|c| c.kind == IcKind::Shutdown)
            {
                channel.request_shutdown();
                self.shutdown_flag.store(false, Ordering::Release);
            }
        }
        let mut memory = Mem(&mut self.memory);
        let mut lines = Vec::new();
        for channel in &mut self.channels {
            let vp = self.channel_vp.get(&channel.relid).copied().unwrap_or(0);
            let mut signal = |relid: u32| {
                let result = hv.signal_synic_event(vp, 2, u16::try_from(relid).unwrap_or(u16::MAX));
                if vp == 0 {
                    format!("signal event flag {relid}: {result:?}")
                } else {
                    format!("signal event flag {relid} on vp {vp}: {result:?}")
                }
            };
            channel.service(&mut memory, now, &mut self.results, &mut lines, &mut signal);
        }
        if let Some(engine) = self.engine.as_mut() {
            let channel_vp = &self.channel_vp;
            let mut signal = |relid: u32| {
                let vp = channel_vp.get(&relid).copied().unwrap_or(0);
                let result = hv.signal_synic_event(vp, 2, u16::try_from(relid).unwrap_or(u16::MAX));
                if vp == 0 {
                    format!("signal event flag {relid}: {result:?}")
                } else {
                    format!("signal event flag {relid} on vp {vp}: {result:?}")
                }
            };
            engine.step(
                &mut self.channels,
                &mut memory,
                now,
                &mut self.results,
                &mut lines,
                &mut signal,
            );
        }
        for line in lines {
            self.vmbus_log.push(line);
        }
        self.service_probes(hv);
    }

    /// Reads what the guest wrote to each open probe channel, collects the records and, for a probe whose responder
    /// wrote replies or whose reading freed the room the guest was waiting for, signals the guest as the IC path does.
    fn service_probes(&mut self, hv: &impl Hypervisor) {
        if self.probes_open.is_empty() {
            return;
        }
        let sent = |host: &Host, id: ChannelId| {
            host.probe_stats(id)
                .map_or(0, |s| s.replies_sent.saturating_add(s.space_signals))
        };
        // Kept from pass to pass so that an idle pass allocates nothing.
        self.probe_sent.clear();
        self.probe_sent
            .extend(self.probes.iter().map(|&id| sent(&self.host, id)));
        let mut memory = Mem(&mut self.memory);
        self.host.poll_probes(&mut memory);
        for (&id, &before) in self.probes.iter().zip(&self.probe_sent) {
            for record in self.host.drain_probe(id) {
                self.probe_log.push(record);
            }
            if sent(&self.host, id) > before {
                let vp = self.channel_vp.get(&id.0).copied().unwrap_or(0);
                let result = hv.signal_synic_event(vp, 2, u16::try_from(id.0).unwrap_or(u16::MAX));
                self.vmbus_log.push(format!(
                    "probe {}: signal event flag {} on vp {vp}: {result:?}",
                    id.0, id.0
                ));
            }
        }
    }

    /// Queues host messages for the processor that took the connection (INITIATE_CONTACT's target vCPU).
    pub(crate) fn queue(&mut self, replies: &[HvMessage]) {
        let at = usize::try_from(self.contact_vp).unwrap_or(0);
        let Some(outbox) = self.outboxes.get_mut(at) else {
            return;
        };
        for message in replies {
            if outbox.len() >= MAX_OUTBOX {
                // The newest is the one dropped: what is queued keeps its order.
                self.outbox_dropped += 1;
                if self.outbox_dropped == 1 {
                    self.vmbus_log.push(format!(
                        "outbox of vp {at} holds {MAX_OUTBOX} messages the guest has not taken; newer ones are dropped"
                    ));
                }
                continue;
            }
            outbox.push_back(message.to_bytes().to_vec());
        }
    }

    /// Forgets every integration-component channel whose relid is no longer in `opened`: the guest sent CLOSE, or UNLOAD
    /// reset the connection. Its rings are the guest's again, so nothing may be written into them, and a later OPEN of the
    /// relid must start a new channel that negotiates from scratch. Under the engine the service's negotiated versions go
    /// too, so its schedule stops instead of failing to send into a ring that is gone.
    fn drop_closed_ic_channels(&mut self, opened: &[(u32, u32)]) {
        let mut gone = Vec::new();
        self.channels.retain(|channel| {
            let open = opened.iter().any(|(relid, _)| *relid == channel.relid);
            if !open {
                gone.push((channel.relid, channel.kind, channel.is_engine()));
            }
            open
        });
        for (relid, kind, engine) in gone {
            self.channel_vp.remove(&relid);
            if engine {
                if let Some(host) = self.engine.as_mut() {
                    host.engine_mut().clear_negotiated(kind.engine_service());
                }
            }
            self.vmbus_log
                .push(format!("channel {relid} closed; {kind:?} service dropped"));
        }
    }

    /// Starts an exchange on every channel the guest has opened since the last call, and notes the processor named by
    /// its OPEN message for the channel's event flag. A probe channel's processor follows each OPEN, and a probe the guest
    /// has closed (or unloaded) is no longer polled.
    pub(crate) fn discover_channels(&mut self) {
        let opened: Vec<(u32, u32)> = self
            .host
            .channels()
            .iter()
            .map(|c| (c.open.relid, c.open.target_vcpu))
            .collect();
        self.probes_open
            .retain(|relid| opened.iter().any(|(open, _)| open == relid));
        self.drop_closed_ic_channels(&opened);
        for (relid, target) in opened {
            if self.channels.iter().any(|c| c.relid == relid) {
                continue;
            }
            if self.probes.iter().any(|id| id.0 == relid) {
                let vp = self.clamp_vp(target);
                let newly_open = self.probes_open.insert(relid);
                let moved = self.channel_vp.insert(relid, vp) != Some(vp);
                if newly_open || moved {
                    if target >= self.cpus {
                        self.vmbus_log.push(format!(
                            "probe channel target vcpu {target} is not a processor of this VM ({}); using vp 0",
                            self.cpus
                        ));
                    }
                    self.vmbus_log.push(format!(
                        "probe channel {relid} opened; event flags go to vp {vp}"
                    ));
                }
                continue;
            }
            let Some(kind) = self
                .services
                .iter()
                .find_map(|(kind, offer)| (offer.relid == relid).then_some(*kind))
            else {
                if self.unserved_noted.insert(relid) {
                    self.vmbus_log
                        .push(format!("channel {relid} opened; no service for it"));
                }
                continue;
            };
            if let Some((send, recv)) = self.host.rings(relid) {
                let vp = self.in_range(target, "channel target vcpu");
                self.channel_vp.insert(relid, vp);
                self.vmbus_log
                    .push(format!("channel {relid} opened; event flags go to vp {vp}"));
                let now = self.clock.now();
                let mut channel =
                    IcChannel::new(relid, kind, send, recv, now).with_profile(self.ic_profile);
                if let Some(engine) = &self.engine {
                    channel = channel.with_engine();
                    if engine.strict_receive() {
                        channel = channel.with_strict_receive();
                    }
                    if engine.immediate_negotiation() {
                        channel = channel.with_immediate_negotiation();
                    }
                }
                if let Some(after) = self.shutdown_after {
                    channel.request_shutdown_at(now + after);
                }
                if self.kvp_probe {
                    channel.probe_kvp();
                }
                self.channels.push(channel);
            }
        }
    }
}
