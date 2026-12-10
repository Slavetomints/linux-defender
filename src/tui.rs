#![allow(missing_docs)]

pub mod app;
pub mod dashboard;
pub(crate) mod jobs;
pub mod logs;
pub mod text;
pub mod tools_view;

pub use app::{App, Tab, run};
