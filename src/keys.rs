//pana dvd keys (no AES)
pub static PANA_DVD_KEYONLY: &[&str] = &[
    ("08E03D859AF9F3EE"), //<=2011

    // Thanks to 
    // https://git.gammaspectra.live/WeebDataHoarder/pana-fw#cmd-recover-lzss-cramfs &
    // https://git.gammaspectra.live/WeebDataHoarder/pana-fw#cmd-recover-gzip-cramfs
    // for these <3
    ("AF4D5B16C298C16D"), // ~2011
    ("9407311B7561F97E"), // ~2012
    ("5D88719745A4EFFF"), // ~2012
    ("38BB0C17D362701F"), // ~2013
    ("EC238CD791456646"), // ~2013
    ("8F8CA88482E43D9B"), // ~2014
    ("21FCA17361E66B4E"), // ~2014

    ("06C943F3B997F7E0"), // ~2018
];

//pana dvd keys (PANAEUSB pair - AES key, AES IV, cust)
pub static PANA_DVD_AESPAIR: &[(&str, &str, &str)] = &[
    ("62A39E1C5594AE09244EB326EF7938FA", "46D03C52B1A398FA03276FDE7CC4EA26", "06C943F3B997F7E0"), // ~2018
];