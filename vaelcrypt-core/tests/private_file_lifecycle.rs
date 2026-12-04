#![cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-private-output",
        any(target_os = "macos", windows)
    )
))]

use std::{
    fs,
    io::{Read, Seek, Write},
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

use vaelcrypt_core::{Error, write_new_file};

#[test]
fn private_writer_can_rewind_and_read_back_before_publication() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("verified");
    let fixture = b"read/write staging fixture";
    write_new_file(&path, |file| {
        file.write_all(fixture)?;
        file.rewind()?;
        let mut read_back = Vec::new();
        file.read_to_end(&mut read_back)?;
        assert_eq!(read_back, fixture);
        assert!(!path.exists());
        Ok(())
    })
    .unwrap();
    assert_eq!(fs::read(path).unwrap(), fixture);
}

#[test]
fn a_failed_writer_leaves_no_final_file_or_private_stage() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("result");
    let result = write_new_file(&path, |file| {
        file.write_all(b"unpublished fixture")?;
        Err(std::io::Error::from(std::io::ErrorKind::StorageFull).into())
    });
    assert!(matches!(result, Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::StorageFull));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn current_process_exit_releases_unpublished_stage() {
    const STAGE_TEST: &str = "VAELCRYPT_STAGE_TEST_DIRECTORY";
    if let Some(root) = std::env::var_os(STAGE_TEST) {
        let root = Path::new(&root);
        write_new_file(&root.join("private").join("result"), |file| {
            file.write_all(b"unpublished fixture")?;
            file.sync_all()?;
            fs::write(root.join("ready"), [])?;
            loop {
                std::thread::park();
            }
        })
        .unwrap();
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let private = root.join("private");
    fs::create_dir(&private).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "current_process_exit_releases_unpublished_stage"])
        .env(STAGE_TEST, root)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let ready = loop {
        if child.try_wait().unwrap().is_some() || Instant::now() >= deadline {
            break false;
        }
        if root.join("ready").exists() {
            break true;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let entries = fs::read_dir(&private)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    let target_existed = private.join("result").exists();
    #[cfg(windows)]
    let staging_inaccessible = entries.len() == 1
        && entries[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(".vaelcrypt-private-")
        && fs::read(&entries[0]).is_err();
    let _ = child.kill();
    assert!(!child.wait().unwrap().success());
    assert!(ready, "writer never reached the staging checkpoint");
    assert!(!target_existed);
    #[cfg(unix)]
    assert!(entries.is_empty(), "Unix plaintext must remain unnamed");
    #[cfg(windows)]
    assert!(
        staging_inaccessible,
        "Windows stage must reject shared data reads"
    );
    assert_eq!(fs::read_dir(&private).unwrap().count(), 0);
}

#[test]
fn termination_after_publication_keeps_only_the_completed_file() {
    const STAGE_TEST: &str = "VAELCRYPT_AFTER_COMMIT_TEST_DIRECTORY";
    if let Some(root) = std::env::var_os(STAGE_TEST) {
        let root = Path::new(&root);
        write_new_file(&root.join("result"), |file| {
            file.write_all(b"completed fixture")?;
            Ok(())
        })
        .unwrap();
        fs::write(root.join("ready"), []).unwrap();
        loop {
            std::thread::park();
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "termination_after_publication_keeps_only_the_completed_file",
        ])
        .env(STAGE_TEST, root)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let ready = loop {
        if child.try_wait().unwrap().is_some() || Instant::now() >= deadline {
            break false;
        }
        if root.join("ready").exists() {
            break true;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let _ = child.kill();
    assert!(!child.wait().unwrap().success());
    assert!(ready, "writer never reached the committed checkpoint");
    assert_eq!(fs::read(root.join("result")).unwrap(), b"completed fixture");
    assert_eq!(fs::read_dir(root).unwrap().count(), 2);
}

#[test]
fn late_collision_keeps_the_competing_file_and_cleans_the_stage() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("résultat.txt");
    let outcome = write_new_file(&path, |file| {
        file.write_all(b"discard me")?;
        fs::write(&path, b"keep me")?;
        Ok(())
    });
    assert!(matches!(outcome, Err(Error::OutputExists)));
    assert_eq!(fs::read(&path).unwrap(), b"keep me");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[cfg(windows)]
#[test]
fn windows_refuses_aliases_and_never_inherits_a_broad_dacl() {
    use std::{os::windows::io::AsRawHandle, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            ACCESS_ALLOWED_ACE,
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetSecurityDescriptorControl,
            OWNER_SECURITY_INFORMATION, SE_DACL_PROTECTED,
        },
    };

    let dir = tempfile::tempdir().unwrap();
    for invalid in [
        "NUL.txt",
        "CoM¹",
        "name:stream",
        "name. ",
        "name\\",
        "name\\.",
    ] {
        assert!(
            matches!(
                write_new_file(&dir.path().join(invalid), |_| panic!("writer ran")),
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::InvalidInput
            ),
            "unexpected result for {invalid}"
        );
    }
    let parent = dir.path().join("inherits");
    fs::create_dir(&parent).unwrap();
    assert!(
        Command::new("icacls")
            .arg(&parent)
            .args(["/grant", "*S-1-1-0:(OI)(CI)(RX)"])
            .status()
            .unwrap()
            .success()
    );
    let junction = dir.path().join("junction");
    assert!(
        Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&parent)
            .status()
            .unwrap()
            .success()
    );
    assert!(matches!(
        write_new_file(&junction.join("must-not-exist"), |_| panic!("writer ran")),
        Err(Error::PrivateOutputWindowsDestination)
    ));
    fs::remove_dir(&junction).unwrap();
    let output = parent.join("output");
    write_new_file(&output, |file| {
        file.write_all(b"test fixture")?;
        Ok(())
    })
    .unwrap();
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);

    let output = fs::File::open(output).unwrap();
    let (mut owner, mut dacl, mut descriptor) = (null_mut(), null_mut(), null_mut());
    let (mut control, mut revision, mut ace) = (0, 0, null_mut());
    // SAFETY: the handle remains live; owner/dacl and ACE are borrowed from
    // the descriptor allocation that GetSecurityInfo returns.
    unsafe {
        assert_eq!(
            GetSecurityInfo(
                output.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor
            ),
            0
        );
        assert!(!dacl.is_null() && !owner.is_null());
        assert_ne!(
            GetSecurityDescriptorControl(descriptor, &mut control, &mut revision),
            0
        );
        assert_ne!(control & SE_DACL_PROTECTED, 0);
        assert_eq!((*dacl).AceCount, 1);
        assert_ne!(GetAce(dacl, 0, &mut ace), 0);
        let ace = &*ace.cast::<ACCESS_ALLOWED_ACE>();
        assert_eq!((ace.Header.AceType, ace.Header.AceFlags), (0, 0));
        assert_ne!(
            EqualSid(owner, std::ptr::addr_of!(ace.SidStart).cast_mut().cast()),
            0
        );
        LocalFree(descriptor);
    }
}

#[cfg(windows)]
#[test]
fn windows_rejects_untrusted_delete_child_on_ancestor_and_pins_parent() {
    let dir = tempfile::tempdir().unwrap();
    let ancestor = dir.path().join("ancestor");
    let parent = ancestor.join("parent");
    fs::create_dir_all(&parent).unwrap();
    assert!(
        Command::new("icacls")
            .arg(&ancestor)
            .args(["/grant", "*S-1-1-0:(DC)"])
            .status()
            .unwrap()
            .success()
    );
    let output = parent.join("output");
    assert!(matches!(
        write_new_file(&output, |_| panic!("writer ran")),
        Err(Error::PrivateOutputUntrustedParent)
    ));
    assert!(!output.exists());
    assert!(
        Command::new("icacls")
            .arg(&ancestor)
            .args(["/remove:g", "*S-1-1-0"])
            .status()
            .unwrap()
            .success()
    );

    let relocated = dir.path().join("relocated");
    write_new_file(&output, |file| {
        file.write_all(b"pinned original path")?;
        assert!(fs::rename(&ancestor, &relocated).is_err());
        Ok(())
    })
    .unwrap();
    assert_eq!(fs::read(&output).unwrap(), b"pinned original path");
    fs::rename(&ancestor, &relocated).unwrap();
}

#[cfg(windows)]
#[test]
fn windows_keeps_final_link_when_a_metadata_handle_outlives_publication() {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;

    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("output");
    let mut held_metadata = None;
    write_new_file(&output, |file| {
        file.write_all(b"completed fixture")?;
        let staging = fs::read_dir(dir.path())?.next().unwrap()?.path();
        assert!(fs::read(&staging).is_err());
        held_metadata = Some(
            fs::OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES)
                .open(staging)?,
        );
        Ok(())
    })
    .unwrap();
    assert_eq!(fs::read(&output).unwrap(), b"completed fixture");
    drop(held_metadata);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}
