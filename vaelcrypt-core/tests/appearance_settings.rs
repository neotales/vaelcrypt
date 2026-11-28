use std::{fs, path::PathBuf};

use vaelcrypt_core::appearance::AppearanceFile;

#[test]
fn explicit_bare_filename_loads_and_saves_in_working_directory() {
    let path = tempfile::Builder::new()
        .prefix(".appearance-test-")
        .tempfile_in(".")
        .unwrap()
        .into_temp_path();
    fs::write(&path, b"dark\n").unwrap();
    let file = AppearanceFile::at(PathBuf::from(path.file_name().unwrap()));
    assert_eq!(file.load().unwrap().as_deref(), Some("dark\n"));
    file.save("light").unwrap();
    assert_eq!(file.load().unwrap().as_deref(), Some("light\n"));
    assert_eq!(fs::read(&path).unwrap(), b"light\n");
}
