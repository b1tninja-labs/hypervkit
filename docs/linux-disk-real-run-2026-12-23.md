# A Linux guest reads the read-only disk (2026-12-23)

One partition run on the owner's word, at `6a827f1`:

    cargo test -p hypervkit-monitor --test storvsc_linux a_linux_guest_reads_the_read_only_disk -- --ignored --nocapture

1 processor, 256 MiB, 45 s deadline, the WSL kernel read in place, an 8 MiB disk held in memory and opened read-only, no
network. Result: 1 passed, 45.03 s. The guest's console:

    hv_vmbus: registering driver hv_storvsc
    scsi 0:0:0:0: Direct-Access     HVMKIT   VIRTUAL DISK     0001 PQ: 0 ANSI: 5
    sd 0:0:0:0: [sda] 16384 512-byte logical blocks: (8.39 MB/8.00 MiB)
    sd 0:0:0:0: [sda] Write Protect is on
    sd 0:0:0:0: [sda] Asking for cache data failed
    sd 0:0:0:0: [sda] Assuming drive cache: write through
    sda: sda1
    sd 0:0:0:0: [sda] Attached SCSI disk

The guest read the partition table. It did not mount a file system or read file data, and one run is one run. "Asking for
cache data failed": the disk does not answer the caching page of MODE SENSE, and Linux carries on with write through.
