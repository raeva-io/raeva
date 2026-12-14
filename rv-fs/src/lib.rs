//! Filesystem helpers shared by the Raeva crates.
//!
//! [`write_file_atomic`] replaces a file so a reader never sees a partial
//! write, and [`temp_file_in`] stages a file for writers that rename several
//! at once; [`NewFileAccess`] picks the mode of the file either creates.
//! [`lock_exclusive_until`] and [`lock_shared_until`] wait for an advisory
//! file lock until a deadline.
//! [`open_lock_file`] opens a file to lock and write in place, and
//! [`unfollowed`] opens without following a final symlink or waiting on a
//! FIFO.
//! [`canonicalize_existing_prefix`], [`plain_path`] and the `join_*`
//! functions resolve and join paths, including Windows verbatim paths.
//! [`RunDir`] is a directory one run keeps while it runs, and [`sweep`]
//! removes those whose run is gone.
//! [`plain_name_is_safe`] and [`is_short_name_alias`] test one file name
//! against what Windows would rewrite or alias.
//!
//! The crate does not know where Raeva keeps its files and does not decide
//! which paths a caller may write: containment checks and the choice of
//! store, config and lockfile paths belong to the callers. It reads no
//! environment variables; relative paths resolve against the current
//! directory.

mod atomic_write;
mod file_lock;
mod path_utils;
mod run_dir;
mod unfollowed;

pub use atomic_write::{
    NewFileAccess, remove_dead_temp_files, temp_file_in, unheld_temp_file, write_file_atomic,
};
pub use file_lock::{lock_exclusive_until, lock_shared_until};
pub use path_utils::{
    canonicalize_existing_prefix, is_short_name_alias, join_module_pom, join_pom_entry,
    join_pom_entry_pom_xml, long_path, plain_name_is_safe, plain_path,
};
pub use run_dir::{Inherited, RunDir, Swept, sweep};
pub use unfollowed::{is_nofollow_symlink, open_lock_file, opened_is_regular, unfollowed};
