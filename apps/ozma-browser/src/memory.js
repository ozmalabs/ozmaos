(function formatPss(kib) {
    const tenths = Math.floor((kib * 10 + 512) / 1024);
    return Math.floor(tenths / 10) + "." + (tenths % 10) + " MiB";
})
