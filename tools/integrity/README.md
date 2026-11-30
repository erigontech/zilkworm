# Finding bit flips: checkpoints, stores and the machine

These are the tools that tracked down a hardware fault on the producer host (the bench host, November 2026),
and the damage it left in the store. They are standalone C. Build each with `gcc -O2 -o <name> <name>.c`.
The keccak ones need `keccak_tiny.h` from this directory. The store repair tool is
`zilk_core/node/cli/codefix.cpp` (`z6m_codefix`), built with the node.

## The signature

On that host, a write through the page cache sometimes cleared **bit 0x08 of byte 2813** of one
4 KiB page. That was a weak cell at physical address `0xa28d50afd`.

A difference of exactly one bit, 1 -> 0, always 0x08, at the same offset within a page, is
hardware. A software bug does not look like that. The faults it left behind:
- the October "bit-3" repairs (see ops-log);
- one bytecode in the store's `code` table: code hash `0x19835dc8…`, byte 1609 stored as 0x67
  instead of 0x6f. Because of it `z6m_reconcile` refused every checkpoint exported from the store,
  with `import: bad snapshot` before `code done`.

## Checkpoints and stores

- **`z6scheck <file.z6s>...`**: checks the chunks of a chunked checkpoint the way the importer's
  first stage does. It verifies that keccak(bytecode) equals the key in CODE, that HDRS headers
  chain by parentHash and the anchor hashes to the header's block hash, and that PREA/PRES records
  ascend across files. It prints every failing record with its file offset. Pass the files in
  manifest order, per kind (HDRS, CODE, PREA, PRES). For a 243 GB checkpoint it takes about 2.5 min.
- **`flipcheck <file> <offset> <len> <key-hex>`**: tries every single-bit change of a record and
  prints the one(s) whose keccak equals the key. Exactly one match means a bit flip, and that
  match is the repair.
- **`z6m_codefix scan|check|fix <state.mdbx> ...`**: the same idea against a store's `code` table.
  `scan` and `check` are read-only and safe beside a running node. `fix` changes one byte. It
  checks the old byte and that keccak of the result equals the key, writes the old row to a backup
  file, and opens the store exclusively, so the node must be stopped.

## The machine

What was found with them, in this order:
1. `diskcheck` showed the fault was not the drive.
2. `copycheck` showed it was not one CPU.
3. `memcheck` alone missed it.
4. `trapcheck` caught it and, run as root, gave the physical page.

- **`diskcheck <file> <GiB> [write|read|both|buffered]`**: writes a pattern (each 4 KiB block: its
  number, then 0xFF) and reads it back O_DIRECT. `both` writes O_DIRECT from one checked buffer;
  `buffered` writes through the page cache. Flips under `buffered` and none under O_DIRECT, on two
  different drives, point at RAM.
- **`copycheck <GiB>`**, pinned with `taskset -c N`: copies an all-ones buffer with `rep movsb`
  (as `copy_from_user` does) and memcpy, and reports changed bytes. Run it once per CPU to rule a
  core in or out.
- **`memcheck <GiB> <passes>`**: fills RAM with six patterns and reads them back at once. It only
  tests the frames the kernel hands it, so it can miss a bad one, as it did here.
- **`trapcheck <GiB> <seconds> [offline]`**: holds RAM full of 0xFF, rescans byte 2813 of every
  page every ~2 s and every byte every ~60 s, and reports any change with its time. This catches
  a cell that decays within seconds, which is how this fault behaved. As root it also prints the
  physical address (`/proc/self/pagemap`). With `offline` it writes that address to
  `/sys/devices/system/memory/soft_offline_page` and watches 60 s more: no further hits means the
  page is fenced for this boot. To fence it at every boot, use the kernel parameter
  `memmap=4K$0x<page>` (written `memmap=4K\\\$0x<page>` in /etc/default/grub).

The kernel's own boot-time `memtest=4` passed the bad address. Don't take a clean boot test as proof.
