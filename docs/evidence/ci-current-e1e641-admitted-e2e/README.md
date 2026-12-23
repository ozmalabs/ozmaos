The two gzip files contain the retained serial output from the historical
`e1e64135` replay. The log hashes in `docs/work-ledger.json` refer to the
decompressed bytes. Verify with `gzip -dc positive.log.gz | sha256sum` and
`gzip -dc negative.log.gz | sha256sum`. These are development fixtures;
packaging them does not establish a new QEMU run or change qualification.
