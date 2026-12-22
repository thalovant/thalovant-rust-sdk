//! The four browser responses. No request text, URLs, scripts or external assets.
use super::{NOT_COMPLETED_TEXT, NOT_FOUND_TEXT, SIGNED_IN_TEXT, WRONG_STATE_TEXT};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Language {
    English,
    French,
}

impl Language {
    /// Choose between the two translations, keeping the browser's order on ties.
    /// Inspect only header lines, never the callback query or the request body.
    pub(super) fn from_head(head: &[u8]) -> Self {
        let mut choice = Self::English;
        let mut best = 0.0;
        for line in head.split(|&b| b == b'\n').skip(1) {
            if line.is_empty() || line == b"\r" {
                break;
            }
            let Some((name, value)) = std::str::from_utf8(line)
                .ok()
                .and_then(|s| s.split_once(':'))
            else {
                continue;
            };
            if !name.eq_ignore_ascii_case("Accept-Language") {
                continue;
            }
            for item in value.split(',') {
                let (tag, quality) = item.split_once(';').map_or((item, 1.0), |(tag, weight)| {
                    let q = weight
                        .trim()
                        .split_once('=')
                        .filter(|(key, _)| key.eq_ignore_ascii_case("q"))
                        .and_then(|(_, q)| q.parse::<f32>().ok())
                        .unwrap_or(0.0);
                    (tag, q)
                });
                if !(quality > best && quality <= 1.0) {
                    continue;
                }
                let tag = tag.trim().split('-').next().unwrap_or_default();
                if tag.eq_ignore_ascii_case("fr") {
                    choice = Self::French;
                } else if tag.eq_ignore_ascii_case("en") {
                    choice = Self::English;
                } else {
                    continue;
                }
                best = quality;
            }
        }
        choice
    }
}

#[derive(Clone, Copy)]
pub(super) enum Outcome {
    SignedIn,
    Incomplete,
    WrongState,
    NotFound,
}

impl Outcome {
    pub(super) fn render(self, language: Language) -> String {
        use Language::{English, French};
        let (summary, headline, next, hint) = match (self, language) {
            (Self::SignedIn, English) => (
                SIGNED_IN_TEXT,
                "You’re signed in.",
                "You can close this tab.",
                "Return to your app to continue.",
            ),
            (Self::SignedIn, French) => (
                "Connexion à Thalovant réussie. Vous pouvez fermer cet onglet.",
                "Connexion réussie.",
                "Vous pouvez fermer cet onglet.",
                "Retournez dans votre application.",
            ),
            (Self::Incomplete, English) => (
                NOT_COMPLETED_TEXT,
                "Sign-in incomplete.",
                "You can close this tab.",
                "Try again from your app.",
            ),
            (Self::Incomplete, French) => (
                "Connexion à Thalovant inachevée.",
                "Connexion inachevée.",
                "Vous pouvez fermer cet onglet.",
                "Réessayez dans votre application.",
            ),
            (Self::WrongState, English) => (
                WRONG_STATE_TEXT,
                "Wrong sign-in tab.",
                "Close this tab and use the latest",
                "sign-in link from your app.",
            ),
            (Self::WrongState, French) => (
                "Cet onglet ne correspond pas à la connexion en cours.",
                "Mauvais onglet.",
                "Fermez cet onglet et utilisez le",
                "dernier lien de votre application.",
            ),
            (Self::NotFound, English) => (
                NOT_FOUND_TEXT,
                "Page not found.",
                "Return to your app and open",
                "the sign-in link from there.",
            ),
            (Self::NotFound, French) => (
                "Page introuvable.",
                "Page introuvable.",
                "Retournez dans votre application",
                "et ouvrez le lien de connexion.",
            ),
        };
        let (accent, icon) = match self {
            Self::SignedIn => ("#75e4c4", "M-13 0l9 9 18-19"),
            Self::Incomplete => ("#ffca82", "M-10-10l20 20m0-20-20 20"),
            Self::WrongState | Self::NotFound => ("#ffca82", "M0-13V3M0 13v.5"),
        };
        // The signed-in summary already includes the instruction to close the tab.
        let instructions = match self {
            Self::SignedIn => String::new(),
            _ => format!("{next} "),
        };
        format!(
            include_str!("result.html"),
            lang = if language == French { "fr" } else { "en" },
            summary = summary,
            headline = headline,
            instructions = instructions,
            next = next,
            hint = hint,
            accent = accent,
            icon = icon,
        )
    }
}
