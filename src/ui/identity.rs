//! Deterministic visual recognition aids derived from a peer's SHA-256/BLAKE3 fingerprint.
//!
//! Callsigns and sigils help humans distinguish peers at a glance without altering the wire
//! protocol. They carry far less entropy than the full fingerprint and are **never** a
//! cryptographic substitute for comparing the 64-hex fingerprint directly.

const ADJECTIVES: [&str; 256] = [
    "able", "active", "agile", "airy", "alert", "alpine", "amber", "ample", "ancient", "apt",
    "arctic", "arid", "ashen", "astral", "auburn", "autumn", "awake", "azure", "balmy", "bare",
    "basic", "bent", "bold", "boreal", "bound", "braided", "brassy", "brave", "breezy", "brief",
    "bright", "brisk", "broad", "bronze", "brown", "brushed", "buoyant", "busy", "calm", "candid",
    "carved", "casual", "chalky", "chilly", "chosen", "chrome", "citrus", "civic", "civil",
    "classic", "clean", "clear", "clever", "close", "cloudy", "coastal", "cobalt", "cold",
    "comely", "common", "cool", "copper", "cosmic", "cozy", "craggy", "crisp", "curved", "cyan",
    "dapper", "dappled", "daring", "dark", "dashing", "deep", "deft", "dense", "dewy", "direct",
    "distant", "downy", "drafty", "draped", "dry", "dusky", "dusty", "eager", "early", "earned",
    "earnest", "earthy", "easy", "elated", "eleven", "empty", "epic", "equal", "even", "exact",
    "fabled", "faint", "fair", "fallow", "famous", "fancy", "fast", "fertile", "fierce", "final",
    "fine", "firm", "first", "fixed", "flat", "fleet", "floral", "fluid", "flying", "foggy",
    "fond", "formal", "frank", "free", "fresh", "frigid", "front", "frosty", "frozen", "frugal",
    "full", "gentle", "gilded", "given", "glad", "glassy", "glossy", "golden", "good", "grand",
    "grassy", "gray", "great", "green", "gritty", "gusty", "hale", "handy", "happy", "hardy",
    "hasty", "hazy", "hearty", "heavy", "helpful", "hidden", "high", "honest", "hosted", "humid",
    "humble", "hushed", "husky", "icy", "ideal", "idle", "indigo", "inky", "inland", "inner",
    "intact", "iron", "ivory", "jade", "jagged", "jaunty", "jolly", "jovial", "joyful", "just",
    "keen", "kind", "known", "lacy", "lanky", "large", "last", "late", "lavish", "leafy", "lean",
    "legal", "level", "light", "limber", "linear", "lithe", "lively", "loamy", "local", "lofty",
    "lone", "long", "loud", "loyal", "lucid", "lucky", "lunar", "lush", "major", "marine", "matte",
    "mature", "mellow", "merry", "mild", "minor", "minty", "misty", "mobile", "modern", "modest",
    "mossy", "muted", "narrow", "native", "natural", "naval", "nearby", "neat", "nested", "new",
    "next", "nice", "nimble", "noble", "nordic", "north", "novel", "oaken", "ochre", "open",
    "orange", "outer", "pale", "pastel", "paved", "peaceful", "pearly", "pewter", "placid",
    "plain", "plucky", "polar", "polite", "prime", "proud", "pure",
];

const NOUNS: [&str; 256] = [
    "acorn", "alder", "anchor", "anemone", "antler", "anvil", "arch", "aspen", "aster", "atoll",
    "aurora", "avocet", "badger", "balsa", "banner", "barge", "bark", "basin", "bay", "beacon",
    "beaver", "beech", "bell", "birch", "bison", "bloom", "bluff", "boulder", "bough", "breeze",
    "briar", "bridge", "brook", "burl", "burrow", "cairn", "canopy", "canyon", "cape", "cardinal",
    "castle", "cavern", "cedar", "chalice", "chasm", "cinder", "citadel", "cliff", "cloud",
    "clover", "coast", "cobble", "comet", "compass", "condor", "conifer", "coral", "cougar",
    "cove", "crane", "crater", "creek", "crest", "cricket", "crow", "crystal", "cypress", "dahlia",
    "dale", "dawn", "deer", "delta", "desert", "dew", "dinghy", "dock", "dolmen", "dove", "drift",
    "dune", "eagle", "echo", "eddy", "egret", "elder", "elm", "ember", "estuary", "falcon",
    "falls", "fawn", "feather", "fennel", "fern", "ferry", "field", "finch", "fir", "fjord",
    "flame", "flint", "flora", "flume", "fog", "foliage", "ford", "forest", "forge", "fox",
    "frond", "frost", "gable", "galaxy", "garden", "gate", "gazelle", "gecko", "geyser", "glacier",
    "glade", "glen", "gorge", "grain", "granite", "gravel", "grove", "gull", "harbor", "hare",
    "hawk", "hazel", "heath", "hedge", "hemlock", "heron", "hill", "hollow", "horizon", "hound",
    "ibis", "icicle", "inlet", "iris", "island", "ivy", "jackal", "jay", "jetty", "juniper",
    "kestrel", "kettle", "kite", "knoll", "lagoon", "lake", "lantern", "larch", "lark", "laurel",
    "leaf", "ledge", "lichen", "lilac", "lily", "linden", "linnet", "llama", "lodge", "loft",
    "loon", "lotus", "lynx", "magpie", "mallow", "maple", "marble", "marsh", "marten", "meadow",
    "mesa", "mill", "minnow", "mist", "moat", "mole", "moon", "moor", "moss", "moth", "mount",
    "myrtle", "narwhal", "nebula", "nectar", "needle", "nest", "newt", "notch", "oak", "oasis",
    "oat", "ocean", "olive", "orbit", "orchid", "oriole", "osprey", "otter", "owl", "palm",
    "panda", "pass", "path", "peak", "pebble", "pelican", "peony", "perch", "petal", "phlox",
    "pika", "pine", "plover", "plum", "pond", "poplar", "poppy", "port", "prairie", "prism",
    "puffin", "puma", "quail", "quarry", "quartz", "quill", "rabbit", "rain", "range", "rapid",
    "raven", "reef", "ridge", "ripple", "river", "robin", "rock", "rook", "rowan", "rush", "sage",
    "salmon", "sand", "sedge", "shell", "spruce",
];

/// Honest stage-accurate trust provenance labels for peer discovery and connections.
#[cfg(any(feature = "tui", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustCopy {
    /// Peer was discovered via mDNS before any QUIC connection has been attempted.
    DiscoveredMdns,
    /// Establishing a connection and checking the receiver's TLS fingerprint pin.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "reserved stage-accurate trust copy covered by unit tests"
        )
    )]
    ConnectingPinCheck,
    /// Fingerprint was explicitly supplied by the user (`--fingerprint`).
    PinnedDirect,
    /// Fingerprint matched the peer's mDNS discovery advertisement.
    DiscoveryMatched,
}

#[cfg(any(feature = "tui", test))]
impl TrustCopy {
    /// Returns honest human-readable trust copy without overclaiming out-of-band verification.
    pub const fn label(&self, unicode: bool) -> &'static str {
        match self {
            Self::DiscoveredMdns => "Discovered via mDNS",
            Self::ConnectingPinCheck => "Checking receiver fingerprint",
            Self::PinnedDirect => {
                if unicode {
                    "Encrypted · Pinned fingerprint"
                } else {
                    "Encrypted | Pinned fingerprint"
                }
            }
            Self::DiscoveryMatched => {
                if unicode {
                    "Encrypted · Discovery fingerprint matched"
                } else {
                    "Encrypted | Discovery fingerprint matched"
                }
            }
        }
    }
}

/// Returns a deterministic 16-bit human recognition callsign derived from `fingerprint[6..8]`.
///
/// This uses bytes beyond [`short_id`] (`fingerprint[0..6]`) so it adds a quick visual cue, but
/// it is **not** a cryptographic replacement for verifying the full 64-hex fingerprint.
pub fn callsign(fingerprint: &[u8; 32]) -> String {
    let adjective = ADJECTIVES[usize::from(fingerprint[6])];
    let noun = NOUNS[usize::from(fingerprint[7])];
    format!("{adjective}-{noun}")
}

/// Generates a deterministic, non-empty 3-row × 6-column symmetric geometric crest.
///
/// Derived from `fingerprint[8..12]`. Uses half-block glyphs (`▀`, `▄`, `█`, ` `) in Unicode mode
/// and `#`, `+`, `.`, ` ` in ASCII mode.
#[cfg(any(feature = "tui", test))]
pub fn sigil_rows(fingerprint: &[u8; 32], unicode: bool) -> [String; 3] {
    let palette = if unicode {
        [' ', '▀', '▄', '█']
    } else {
        [' ', '.', '+', '#']
    };
    let bits = u32::from_be_bytes([
        fingerprint[8],
        fingerprint[9],
        fingerprint[10],
        fingerprint[11],
    ]);

    let mut grid = [[0u8; 3]; 3];
    let mut non_empty = false;
    for (row, cells) in grid.iter_mut().enumerate() {
        for (col, cell) in cells.iter_mut().enumerate() {
            let shift = (row * 3 + col) * 2;
            let value = ((bits >> shift) & 0b11) as u8;
            *cell = value;
            if value != 0 {
                non_empty = true;
            }
        }
    }

    if !non_empty {
        grid[1][2] = 3;
    }

    std::array::from_fn(|row| {
        let left = grid[row];
        let mut line = String::with_capacity(6 * 3);
        for idx in [left[0], left[1], left[2], left[2], left[1], left[0]] {
            line.push(palette[usize::from(idx)]);
        }
        line
    })
}

/// Returns the 12-character lowercase hexadecimal short ID (`fingerprint[0..6]`).
pub fn short_id(fingerprint: &[u8; 32]) -> String {
    hex::encode(&fingerprint[..6])
}

/// Formats the full 64-hex fingerprint as two lines of eight 4-character groups.
#[cfg(test)]
pub fn grouped_fingerprint(fingerprint: &[u8; 32]) -> [String; 2] {
    let encoded = hex::encode(fingerprint);
    [
        format_group_line(&encoded[..32]),
        format_group_line(&encoded[32..]),
    ]
}

/// Wraps the full 64-hex fingerprint into evenly grouped rows fitting within `max_cols`.
///
/// Uses 2 rows at `>= 39` columns, 4 rows at `>= 19` columns, and 8 rows at `>= 9` columns.
/// Returns `None` below `9` columns so callers show an explicit resize message rather than
/// silently clipping fingerprint digits.
#[cfg(any(feature = "tui", test))]
pub fn fingerprint_rows(fingerprint: &[u8; 32], max_cols: usize) -> Option<Vec<String>> {
    let chunk_hex_len = if max_cols >= 39 {
        32
    } else if max_cols >= 19 {
        16
    } else if max_cols >= 9 {
        8
    } else {
        return None;
    };

    let encoded = hex::encode(fingerprint);
    let mut rows = Vec::with_capacity(encoded.len() / chunk_hex_len);
    for offset in (0..encoded.len()).step_by(chunk_hex_len) {
        rows.push(format_group_line(&encoded[offset..offset + chunk_hex_len]));
    }
    Some(rows)
}

#[cfg(any(feature = "tui", test))]
fn format_group_line(segment: &str) -> String {
    let mut line = String::with_capacity(segment.len() + segment.len() / 4);
    for (idx, chunk) in segment.as_bytes().chunks(4).enumerate() {
        if idx > 0 {
            line.push(' ');
        }
        for &byte in chunk {
            line.push(char::from(byte));
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{
        callsign, fingerprint_rows, grouped_fingerprint, short_id, sigil_rows, TrustCopy,
        ADJECTIVES, NOUNS,
    };

    #[test]
    fn wordlists_should_be_unique_disjoint_and_lowercase_ascii() {
        let adj_set: HashSet<&str> = ADJECTIVES.iter().copied().collect();
        let noun_set: HashSet<&str> = NOUNS.iter().copied().collect();

        assert_eq!(adj_set.len(), 256);
        assert_eq!(noun_set.len(), 256);
        assert!(adj_set.is_disjoint(&noun_set));

        for word in ADJECTIVES.iter().chain(NOUNS.iter()) {
            assert!(!word.is_empty());
            assert!(word.bytes().all(|b| b.is_ascii_lowercase()));
        }
    }

    #[test]
    fn callsign_should_be_deterministic_and_use_bytes_beyond_short_id() {
        let fp_a = [0u8; 32];
        let mut fp_b = [0u8; 32];
        fp_b[6] = 1;
        assert_eq!(short_id(&fp_a), short_id(&fp_b));
        assert_eq!(callsign(&fp_a), callsign(&fp_a));
        assert_ne!(callsign(&fp_a), callsign(&fp_b));
    }

    #[test]
    fn sigil_rows_should_be_non_empty_symmetric_three_by_six() {
        for fp in [[0u8; 32], [0xFFu8; 32], {
            let mut mixed = [0u8; 32];
            mixed[8..12].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
            mixed
        }] {
            for unicode in [true, false] {
                let rows = sigil_rows(&fp, unicode);
                let mut any_ink = false;
                for row in &rows {
                    let chars: Vec<char> = row.chars().collect();
                    assert_eq!(chars.len(), 6);
                    assert_eq!(chars[0], chars[5]);
                    assert_eq!(chars[1], chars[4]);
                    assert_eq!(chars[2], chars[3]);
                    if chars.iter().any(|&c| c != ' ') {
                        any_ink = true;
                    }
                    if !unicode {
                        assert!(row.is_ascii());
                    }
                }
                assert!(any_ink);
            }
        }
    }

    #[test]
    fn grouped_fingerprint_should_preserve_full_64_hex_chars() {
        let fp: [u8; 32] = std::array::from_fn(|i| i as u8);
        let [top, bottom] = grouped_fingerprint(&fp);
        assert_eq!(top.split(' ').count(), 8);
        assert_eq!(bottom.split(' ').count(), 8);
        assert!(top
            .split(' ')
            .chain(bottom.split(' '))
            .all(|g| g.len() == 4));
        let joined: String = top
            .chars()
            .chain(bottom.chars())
            .filter(|&c| c != ' ')
            .collect();
        assert_eq!(joined, hex::encode(fp));
        assert_eq!(joined.len(), 64);
    }

    #[test]
    fn fingerprint_rows_should_wrap_without_dropping_digits() {
        let fp: [u8; 32] = std::array::from_fn(|i| i as u8);
        let expected_hex = hex::encode(fp);

        for (max_cols, expected_rows) in [(40, 2), (28, 4), (19, 4), (10, 8), (9, 8)] {
            let rows = fingerprint_rows(&fp, max_cols).unwrap_or_else(|| unreachable!());
            assert_eq!(rows.len(), expected_rows, "max_cols={max_cols}");
            assert!(rows.iter().all(|row| row.len() <= max_cols));
            let joined: String = rows
                .iter()
                .flat_map(|r| r.chars())
                .filter(|&c| c != ' ')
                .collect();
            assert_eq!(joined, expected_hex);
            assert_eq!(joined.len(), 64);
        }

        assert_eq!(fingerprint_rows(&fp, 8), None);
    }

    #[test]
    fn trust_copy_should_never_overclaim_verified_and_honor_ascii() {
        for copy in [
            TrustCopy::DiscoveredMdns,
            TrustCopy::ConnectingPinCheck,
            TrustCopy::PinnedDirect,
            TrustCopy::DiscoveryMatched,
        ] {
            for unicode in [true, false] {
                let label = copy.label(unicode);
                assert!(!label.to_ascii_lowercase().contains("verified"));
                if !unicode {
                    assert!(label.is_ascii(), "expected ASCII for {label:?}");
                }
            }
        }
        assert_eq!(TrustCopy::DiscoveredMdns.label(true), "Discovered via mDNS");
        assert_eq!(
            TrustCopy::ConnectingPinCheck.label(true),
            "Checking receiver fingerprint"
        );
        assert!(TrustCopy::PinnedDirect
            .label(true)
            .starts_with("Encrypted · "));
        assert!(TrustCopy::PinnedDirect
            .label(false)
            .starts_with("Encrypted | "));
        assert!(TrustCopy::DiscoveryMatched
            .label(true)
            .starts_with("Encrypted · "));
        assert!(TrustCopy::DiscoveryMatched
            .label(false)
            .starts_with("Encrypted | "));
    }
}
