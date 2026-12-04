#![forbid(unsafe_code)]
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

mod adapter;
mod appearance;
mod documents;
mod filter;
mod keybook;
mod keys;
mod model;
#[cfg(test)]
mod tests;
mod view;

use model::State;
use rune::{App, AppSpec, WindowOptions};
use vaelcrypt_core::appearance::{AppearanceFile, Client};

const SIZE: (f32, f32) = (700.0, 744.0);

fn main() -> std::process::ExitCode {
    let app = App::new(AppSpec {
        scenes: &[
            ("light", |s: &mut State| s.appearance.preview_light()),
            ("keys", |s: &mut State| {
                s.keys.open = true;
                s.refresh_sender();
            }),
        ],
        ..AppSpec::new("Vaelcrypt", SIZE, State::default, view::render)
    })
    .window_options(WindowOptions {
        min_size: Some((600.0, 480.0)),
        ..Default::default()
    })
    .on_close_request(State::request_close);
    let handle = app.handle();
    match app
        .init(move || State {
            handle: Some(handle),
            appearance: appearance::Appearance::load(
                AppearanceFile::for_user(Client::Desktop).ok(),
            ),
            ..State::default()
        })
        .try_run()
    {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("Vaelcrypt could not start its window or headless renderer.");
            std::process::ExitCode::FAILURE
        }
    }
}
