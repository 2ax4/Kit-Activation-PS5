# PermDevAct

One PS5 2.50 payload that refreshes a devkit's activation expiry to **500 days
from its secure clock**. It uses an authenticated SNVS route tested on one
2.50 devkit. Days can be edited obviously the oxymoron of perm and 500 days exists. 

MAKE SURE YOU DEFEAT HV FIRST (i've included by build of jump table method, it will clear vmcbs all on all cores without rest mode it takes about 25 seconds)


## What the ELF does

1. Requires exact firmware `0x02500008`, the known 2.50 kernel layout, and
   three console-specific keys supplied in `src/console_keys.private.c`.
2. Reads the kernel's secure-clock baseline and checks it against the ordinary
   clock. A difference over 15 minutes stops the payload.
3. Opens a fresh authenticated Floyd session.
4. Authenticates SNVS sector `0x01` and the existing DevAct sector `0x09`.
   If `0x01` is the exact original 2.50 state seen on the reference devkit (`01 41`
   followed by zeros), it writes and verifies the exact post-activation state
   (`01 22` followed by zeros). If `0x01` already has that activated state,
   it leaves it alone. An unknown `0x01` value stops before any write.
5. Writes sector `0x09` with `valid=1`, `active=1`, expiry at secure
   time plus `500 * 86400` seconds, issue number `0`, issue time one day before
   secure time, flags `0`, and type `0`. The one-day issue cushion follows the
   proven 2.50 record layout; the expiry itself is exactly 500 days from run
   time.
6. Authenticates an immediate readback and compares both the encrypted record
   and its decoded 32-byte value with the request. It restores every temporary
   kernel bridge change after each ICC exchange and logs the result to klog.

Sector `0x06` contains a signed clock offset, so this payload leaves it alone.
The earlier three-write experiment changed `0x06`, `0x01`, and `0x09`, but the
`0x06` timestamp write was erroneous and later restored to the console's
original offset. The code supports the two known `0x01` states.

## Build

The checked-in `src/console_keys.c` contains **only zero placeholders**. The
default ELF builds but stops before any ICC request. To make an ELF for a
specific devkit, create `src/console_keys.private.c` with that console's
16-byte Floyd secret, 32-byte SNVS XTS pair, and 32-byte SNVS HMAC key. The
Makefile uses that ignored private file automatically.

The offline generator can create the ignored private source:

```text
python tools/generate_console_keys.py --root-keys ROOT.json \
  --ipl-body IPL_C.body.dec.bin --floyd-record floyd_record.bin \
  --verify-sector01 sector01_stored_record.bin \
  --verify-sector09 sector09_stored_record.bin
```

The two `--verify-sector` inputs are optional, but using known authenticated
records checks that the derived keys match that console before building. The
generator never prints the keys.

Output: `PermDevAct.elf`. Run it through the existing 2.50 payload loader on a
jailbroken devkit and monitor klog for `[PermDevAct]`. A successful write ends
with `verified: activation expires in 500 days`. An ELF built with the blank
template exits before any ICC or SNVS request.

```
Credit: 

Shuffle - Initial uart research 

Flatz - help, tips, where to look etc all round the goat

John Törnblom - sdk king appreciate you

ChendoChap + Specter - byepervisor

SonicIso - test dummy (thank you) discovered unbrick method if something goes wrong)```
