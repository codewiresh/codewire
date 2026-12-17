//! Shared terminal presentation for ordinary `cw` commands.
//!
//! One renderer decides what a command may draw from the terminal it runs
//! on ([`Capabilities`]), names each status with a glyph that keeps its
//! meaning without colour ([`Style`]), animates only the row doing active
//! work ([`StatusLine`] with [`Spinner`]), writes the durable lifecycle
//! result ([`LifecycleSummary`]) and offers a searchable choice
//! ([`Picker`], [`run_picker`]) or a multi-select checklist ([`Checklist`],
//! [`run_checklist`]) on an interactive terminal, and draws the wordmark and
//! lights the wire from the previous cw to the new one after `cw upgrade`
//! ([`play_upgrade_wire`]).
//!
//! Streams: progress and the interactive widgets draw on stderr; a
//! summary's `render` is the durable result for stdout. Nothing here emits a
//! redraw sequence unless [`Capabilities::live`] is set, and machine (JSON)
//! output receives no progress, escapes or decoration. Every
//! server-provided string passes through the shared control-character
//! sanitizer before it is drawn.

// Phase 2 of the v0.4.0 CLI UX Program wires these primitives into the
// lifecycle, `use`, `upgrade` and inventory commands; until then only tests
// use them.
#![allow(dead_code)]

mod caps;
mod checklist;
mod interactive;
mod keys;
mod message_input;
mod picker;
mod spinner;
mod status_line;
mod style;
mod summary;
mod text_input;
mod upgrade_wire;
mod wordmark;

#[cfg(all(test, unix))]
mod pty_tests;

// The module's API for Phase 2; unused until then, like the items above.
#[allow(unused_imports)]
pub(crate) use self::{
    caps::{Capabilities, Charset, Motion, OutputMode, TerminalFacts},
    checklist::{Checklist, ChecklistItem, ChecklistOutcome, ChecklistStep, run_checklist},
    interactive::{Interaction, Step, Widget, range_line, run_in_alternate_screen, window},
    keys::{Key, decode_keys, needs_more_input},
    message_input::run_message_input,
    picker::{Picker, PickerOutcome, PickerRow, PickerStep, run_picker},
    spinner::{FRAME_INTERVAL, Spinner},
    status_line::StatusLine,
    style::{HELP, Line, Role, Status, Style, hyperlink_id, safe_hyperlink, styled_help},
    summary::{
        Allocation, CredentialsNote, LifecycleSummary, MeshPlacement, NetworkRef, Outcome,
        SourcePlacement, SourceRef, VmLocation, render_next,
    },
    text_input::run_text_input,
    upgrade_wire::play_upgrade_wire,
};
