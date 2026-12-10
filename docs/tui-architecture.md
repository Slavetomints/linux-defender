# TUI architecture refactor

Status: done (steps 1-5). Branch: `refactor/tui-architecture`.

This spec describes how the TUI (`src/tui.rs`, `src/tui/`) is being restructured so
that a bug in a shared behaviour is fixed once for every tab, and so that new tabs get
correct behaviour by default instead of by copy-paste.

## Why

`src/tui/app.rs` is about 4,800 lines and each tab rebuilds the same plumbing by hand:

- **Six hand-rolled job pipelines.** Scan, Hardening, Monitor, Backups, Restore and
  Router each have their own `*_running` flag, channel pair and drain block in
  `App::tick()`. Each one treats "done", ANSI stripping and panics slightly differently.
- **One 740-line key handler** in `run_inner`: a nested match over open modal, then
  current tab, then key.
- **Inconsistent widgets.** Some lists scroll and some don't, output panes disagree on
  scroll direction, some modals are clamped to the terminal and some panic, some
  destructive keys need a second press and some fire immediately.
- **Fixed-rate redraw.** The loop redraws every 100 ms whether or not anything changed.

The xhigh review of the TUI found 23 issues; most are the same defect repeated across
these copies. The finding numbers below refer to that review.

## Target design

### 1. `sanitize()` at the ingestion boundary

One function, `tui::text::sanitize`, strips ANSI escape sequences and replaces every
other control character. Everything from outside the process passes through it once
when it enters TUI state: job output, findings, log tail lines, `who` output and auth
events. Render code only ever sees clean text.

Fixes: terminal escape injection via findings (1), raw ANSI in the router pane (16).

### 2. Log ingestion layer

- **Safe open.** Tailed and preserved files are opened one path component at a time
  with `openat(O_NOFOLLOW)`, `O_NONBLOCK` on the file, and must be regular files
  with one link. Anything else (symlink anywhere in the path, `..`, hard link, FIFO,
  device) is skipped and reported, never read.
- **Line assembly.** Partial lines at EOF are buffered until their newline arrives.
- **Rotation.** On an inode change the old descriptor is read to EOF before switching.
- **One tail per file.** Sources are keyed by path, so the same file is never tailed
  twice; one tail fans out to every pane that shows it and to the preserved copy.
- **Preserved copies.** Named from the full source path (`var_log_nginx_error.log`) so
  two sources with the same file name can't collide, created `0700` (dirs) and `0600`
  (files). Control bytes, DEL and UTF-8 C1 controls are written as `\xNN` and `\` as
  `\\`, so a copy is safe to `cat` and `printf '%b'` restores the original bytes.

Fixes: 2, 3, 9, 21, 22, 23.

### 3. One job runner

A single job abstraction replaces the six pipelines:

```rust
enum JobEvent {
    Line(String),      // already sanitized
    Finding(Finding),
    Done(Result<(), String>),
}

struct JobSlot {
    running: bool,
    output: OutputBuffer,   // bounded
    rx: Option<Receiver<JobEvent>>,
}
```

The runner spawns the worker inside `catch_unwind` with a drop guard, so `Done` is
always sent, including after a panic. `Done` carries success or failure explicitly
instead of being inferred from an empty string. `JobSlot::start` refuses to start while
a job is running. Finding-producing actions (`x`) run as jobs instead of on the UI
thread.

Fixes: 5, 10, 12, 13, 14, 15.

### 4. Shared widgets

- **`ScrollList`**: cursor, optional checkboxes, offset that keeps the cursor on screen.
  Fixes 18.
- **`OutputPane`**: scroll measured back from the newest line, `0` means follow, used by
  every job tab and the Logs tab. Fixes 17.
- **`Modal` / form**: always clamped to the terminal area, scrolls a window of fields
  around the focused one when they don't fit. Fixes 19, 20.
- **Message bar**: one global notice line drawn on every tab, replacing
  `action_feedback` that is only drawn inside the finding-detail popup. Fixes 11.
- **`Confirm`**: one confirmation primitive (timed second press or confirm modal) used
  by every destructive action: `x`, nftbuild `r`, `S`, quit while a job runs. Fixes 6.

### 5. Tabs as modules behind a `View` trait

```rust
trait View {
    fn tick(&mut self, ctx: &mut Ctx);
    fn handle_key(&mut self, key: KeyEvent, ctx: &mut Ctx) -> Action;
    fn render(&self, f: &mut Frame, area: Rect, ctx: &Ctx);
}
```

Each tab lives in its own module under `src/tui/views/`. `app.rs` keeps only the tab
list, global keys, the active modal and the message bar. Tabs return an `Action`
(start job, open modal, notify, confirm) instead of mutating `App` fields directly.

**As built (step 4).** The views live in `src/tui/app/views/`, one module per tab,
plus `modals.rs` for the dialogs that take keys first and draw on top. The trait is
smaller than sketched:

```rust
trait View: Sync {
    fn handle_key(&self, app: &mut App, key: KeyCode);
    fn render(&self, f: &mut Frame, area: Rect, app: &mut App);
}
```

Tab state stays in `App`, and views mutate it directly instead of returning an
`Action`. Jobs, the notice bar and the confirm gate are shared across tabs, so moving
state into each view would only have added plumbing. `tick` stays on `App` because
the jobs and pollers it drains are not owned by any one tab. Hardening, Monitor,
Backups and Service Restore are a single `JobTabView` configured four ways. Router
and those four tabs all keep their cursor, output and job in one `JobTab`, which
caps the output at 5000 lines and gives every output pane the same scroll keys and
line colors. Adding a tab takes a module, an impl of `View` and one arm in
`views::view`.

### 6. Performance

- **Event-driven loop.** Keys, job events, log lines and a slow timer share one
  channel; the main thread blocks on it instead of polling every 100 ms.
- **Redraw on change.** A dirty flag set by state changes; idle draws cost nothing.
- **Bounded buffers** for every output and log buffer.
- **No per-frame allocation** where avoidable (`display_findings`, popup text wrapping).
- **Pollers off the main thread** (extends the existing `poll_rx` pattern).

Measure before and after; don't assume.

**As built (step 4).** There is no single channel. `tick()` reports whether anything
changed: findings, log lines, job events, poll results or an expired router
deadline. The loop redraws only on a change, a key, a resize or a 1 s heartbeat (for
the clock and the commit-confirm countdown). Input is still polled every 100 ms, so
an idle TUI ticks 10 times a second and draws once a second instead of 10 times.
While a wizard is open the loop draws every tick, because wizards update from their
own threads. `tick` no longer builds the `display_findings` Vec just to count it.
Collapsing the job and tail channels into one event channel would let the loop block
instead of polling, but it needs `JobSlot` and `LogPane` to share a sender. That is
left for later: what is left of the idle cost is ten `try_recv` sweeps a second.

### 7. Testability

- Parsers (`who`, auth lines, timestamps) are pure functions with fixture tests for
  every format and locale they must handle. Fixes 7, 8 by test.
- Render tests with ratatui `TestBackend` draw every tab and modal at 80x24 and at 36
  columns, so "crashes or squashes on a small terminal" fails in CI.

## Plan

Each step ships on its own and fixes real findings along the way.

1. `sanitize()` and the log ingestion layer.
2. Job runner; migrate Router first, then the other tabs one at a time.
3. Shared widgets and `Confirm`; swap them in on every tab.
4. Split tabs into modules behind `View`; redraw on change. (Done; see the
   "as built" notes in sections 5 and 6.)
5. Remaining logic findings (4, 7, 8) with tests. (Done; 4 was fixed in step 2.)
