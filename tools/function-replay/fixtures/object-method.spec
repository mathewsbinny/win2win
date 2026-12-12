# Initialized receiver executes an indirect call through vtable slot 1.
entry 0x401000
sentinel 0xdeadf00d
budget 100
regs 0 0x19000100 0 0 0x19001100 0 0 0 0x202 0x1f80
mem 0x19000100 0002001905000000
mem 0x19000200 0000000020104000
mem 0x190010f4 0000000000000000000000000df0adde07000000
dump 0x19000100 8
dump 0x190010f4 12
stub 0x401040 0x20 1 1
---
# Same entry with an unmapped receiver. The load must fault at its own PC.
entry 0x401000
sentinel 0xdeadf00d
budget 100
regs 0 0x19030000 0 0 0x19001100 0 0 0 0x202 0x1f80
mem 0x190010f4 0000000000000000000000000df0adde07000000
dump 0x190010f4 12
