# hvworker-nic-legacy

Pure models of two legacy Ethernet cards, so that the guests which already carry drivers for them (the GNU Hurd installer's
`netdde`, Linux, and perhaps Windows) have a network card to find. No `unsafe`, no I/O, no partitions. Register facts come
from a decompiler reading of the drivers, not from a datasheet; see `docs/targets/legacy.md` sections 16.26 to 16.30.
