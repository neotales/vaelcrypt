//! Desktop theme selection, validation and persistence.

use std::io;

use rune::{Color, SelectionStyle, TextEdit, Tx};
use vaelcrypt_core::appearance::{AppearanceFile, Rgb};

use crate::model::State;

const INVALID_FILE: &str =
    "The saved theme has invalid contents. Using Dark; save a theme to replace it.";
const UNREADABLE_FILE: &str = "Could not read the saved theme. Using Dark; check desktop-theme and its config directory for permissions or blocking entries.";
const NO_FILE_LOCATION: &str = "No per-user desktop theme location is available.";

#[derive(Clone, Copy, Default)]
enum Theme {
    #[default]
    Dark,
    Light,
    Custom([Rgb; 3]),
}

impl Theme {
    fn name(self) -> &'static str {
        match self {
            Self::Dark => "Dark",
            Self::Light => "Light",
            Self::Custom(_) => "Custom",
        }
    }

    fn colors(self) -> [Rgb; 3] {
        match self {
            Self::Dark => [
                Rgb([11, 20, 19]),
                Rgb([237, 248, 239]),
                Rgb([180, 236, 156]),
            ],
            Self::Light => [Rgb([232, 238, 230]), Rgb([20, 44, 37]), Rgb([26, 99, 77])],
            Self::Custom(colors) => colors,
        }
    }

    fn parse(value: &str) -> Result<Self, &'static str> {
        match value.split(' ').collect::<Vec<_>>().as_slice() {
            ["dark"] => Ok(Self::Dark),
            ["light"] => Ok(Self::Light),
            ["custom", background, text, accent] => {
                let parse = |color: &str| {
                    color
                        .parse()
                        .map_err(|_| "Use #RRGGBB for all three colors.")
                };
                Ok(Self::Custom([
                    parse(background)?,
                    parse(text)?,
                    parse(accent)?,
                ]))
            }
            _ => Err(INVALID_FILE),
        }
    }

    fn encode(self) -> String {
        match self {
            Self::Dark => "dark".to_owned(),
            Self::Light => "light".to_owned(),
            Self::Custom([background, text, accent]) => {
                format!("custom {background} {text} {accent}")
            }
        }
    }
}

pub(crate) struct Palette {
    pub(crate) bg: Color,
    pub(crate) surface: Color,
    pub(crate) field: Color,
    pub(crate) hover: Color,
    pub(crate) border: Color,
    pub(crate) ink: Color,
    pub(crate) quiet: Color,
    pub(crate) accent: Color,
    pub(crate) on_accent: Color,
    pub(crate) warning: Color,
}

impl Palette {
    fn build(theme: Theme) -> Result<Self, &'static str> {
        let [bg, ink, accent] = theme.colors().map(color);
        let readable = |fg, background| contrast(fg, background) >= 4.5;
        if !readable(ink, bg) || !readable(accent, bg) {
            return Err(
                "Text and accent each need at least 4.5:1 contrast against the background.",
            );
        }
        // Mix only as far as text/focus colors remain readable. Hover gets
        // the strongest allowed tint; cards and fields use less.
        let tint = |amount| {
            (1..=amount)
                .rev()
                .map(|step| bg.mix(ink, f32::from(step) / 100.0))
                .find(|b| readable(ink, *b) && readable(accent, *b))
                .unwrap_or(bg)
        };
        let [surface, field, hover] = [2u8, 4, 12].map(tint);
        let all = [bg, surface, field, hover];
        let text_on_all = |fg| all.iter().all(|bg| readable(fg, *bg));
        let quiet = (1..=30u8)
            .rev()
            .map(|step| ink.mix(bg, f32::from(step) / 100.0))
            .find(|fg| text_on_all(*fg))
            .unwrap_or(ink);
        let border = (1..=100u8)
            .map(|step| bg.mix(ink, f32::from(step) / 100.0))
            .find(|fg| all.iter().all(|bg| contrast(*fg, *bg) >= 3.0))
            .unwrap_or(ink);
        let warning = [Rgb([255, 180, 181]), Rgb([144, 52, 72])]
            .map(color)
            .into_iter()
            .find(|fg| text_on_all(*fg))
            .unwrap_or(ink);
        let on_accent = if contrast(Color::BLACK, accent) >= contrast(Color::WHITE, accent) {
            Color::BLACK
        } else {
            Color::WHITE
        };
        Ok(Self {
            bg,
            surface,
            field,
            hover,
            border,
            ink,
            quiet,
            accent,
            on_accent,
            warning,
        })
    }

    /// Use a distinct fill/ink pair even when the hover tint equals the field.
    pub(crate) fn selection(&self) -> SelectionStyle {
        SelectionStyle::new(self.accent)
            .ink(self.on_accent)
            .inactive(self.accent, Some(self.on_accent))
    }
}

fn color(Rgb(rgb): Rgb) -> Color {
    let [r, g, b] = rgb.map(|c| rune::color::srgb_decode(f32::from(c) / 255.0));
    Color { r, g, b, a: 1.0 }
}

fn contrast(left: Color, right: Color) -> f32 {
    let (left, right) = (left.luminance(), right.luminance());
    (left.max(right) + 0.05) / (left.min(right) + 0.05)
}

pub(crate) struct Appearance {
    file: Option<AppearanceFile>,
    theme: Theme,
    pub(crate) palette: Palette,
    pub(crate) open: bool,
    pub(crate) background: TextEdit,
    pub(crate) text: TextEdit,
    pub(crate) accent: TextEdit,
    pub(crate) message: Option<&'static str>,
}

impl Default for Appearance {
    fn default() -> Self {
        let theme = Theme::default();
        let [background, text, accent] = draft(theme);
        Self {
            file: None,
            theme,
            palette: Palette::build(theme).expect("Dark preset is readable"),
            open: false,
            background,
            text,
            accent,
            message: None,
        }
    }
}

impl Appearance {
    /// Loads the saved desktop theme once; an invalid setting keeps the accessible default.
    pub(crate) fn load(file: Option<AppearanceFile>) -> Self {
        let mut result = Self {
            file,
            ..Self::default()
        };
        let saved = result
            .file
            .as_ref()
            .ok_or(NO_FILE_LOCATION)
            .and_then(|file| {
                file.load().map_err(|error| match error.kind() {
                    io::ErrorKind::InvalidData => INVALID_FILE,
                    _ => UNREADABLE_FILE,
                })
            });
        match saved {
            Ok(None) => {}
            Ok(Some(value)) => {
                if let Ok(theme) = Theme::parse(value.strip_suffix('\n').unwrap_or(&value))
                    && let Ok(palette) = Palette::build(theme)
                {
                    result.apply(theme, palette);
                } else {
                    result.message = Some(INVALID_FILE);
                }
            }
            Err(message) => result.message = Some(message),
        }
        result
    }

    /// Uses the named light preview scene without changing saved preferences.
    pub(crate) fn preview_light(&mut self) {
        self.apply(
            Theme::Light,
            Palette::build(Theme::Light).expect("Light preset is readable"),
        );
    }

    /// Returns the label of the applied theme, not the draft.
    pub(crate) fn name(&self) -> &'static str {
        self.theme.name()
    }

    fn apply(&mut self, theme: Theme, palette: Palette) {
        self.theme = theme;
        self.palette = palette;
        [self.background, self.text, self.accent] = draft(theme);
    }

    fn save(&mut self, theme: Theme) -> Result<(), &'static str> {
        let palette = Palette::build(theme)?;
        self.file
            .as_ref()
            .ok_or(NO_FILE_LOCATION)?
            .save(&theme.encode())
            .map_err(|_| "Could not save the theme. The previous theme is still active; check desktop-theme and its config directory for permissions or blocking entries.")?;
        self.apply(theme, palette);
        Ok(())
    }
}

fn draft(theme: Theme) -> [TextEdit; 3] {
    theme.colors().map(|color| TextEdit::new(color.to_string()))
}

impl State {
    /// Shows or hides appearance controls without touching the queue or key settings.
    pub(crate) fn toggle_appearance(&mut self, _: &mut Tx) {
        if self.editable() {
            self.appearance.open = !self.appearance.open;
        }
    }

    /// Selects and saves the built-in dark theme if appearance is editable.
    pub(crate) fn save_dark(&mut self, _: &mut Tx) {
        self.save_theme(Ok(Theme::Dark));
    }

    /// Selects and saves the built-in light theme if appearance is editable.
    pub(crate) fn save_light(&mut self, _: &mut Tx) {
        self.save_theme(Ok(Theme::Light));
    }

    /// Validates and saves the draft; invalid colors leave the applied theme intact.
    pub(crate) fn save_custom(&mut self, _: &mut Tx) {
        let a = &self.appearance;
        let colors = [&a.background, &a.text, &a.accent].map(|edit| edit.text.parse());
        self.save_theme(match colors {
            [Ok(bg), Ok(text), Ok(accent)] => Ok(Theme::Custom([bg, text, accent])),
            _ => Err("Use #RRGGBB for all three colors."),
        });
    }

    fn save_theme(&mut self, theme: Result<Theme, &'static str>) {
        if self.editable() && self.appearance.open {
            self.appearance.message =
                Some(match theme.and_then(|theme| self.appearance.save(theme)) {
                    Ok(()) => "Theme saved.",
                    Err(message) => message,
                });
        }
    }
}
