//! Native sign-in sheet (macOS).
//!
//! The web form cannot be filled by system AutoFill, so on macOS sign-in
//! prompts are shown as an AppKit sheet on the main window. Its fields are
//! real `NSTextField`/`NSSecureTextField`s tagged with username, password and
//! one-time-code content types, so the system AutoFill (Passwords and any
//! enabled credential provider extension) can offer to fill them.
//!
//! The UI passes the prompt with labels already localized; the answers go back
//! to the UI, which submits them through the normal `auth_submit` path. After
//! an answer the sheet stays open and busy until the UI shows the next prompt
//! (updating the sheet in place when only the error changed) or closes it.

use std::collections::HashMap;

use pvpn_core::state::{AppError, ErrorCode};
use serde::{Deserialize, Serialize};
use tauri::AppHandle;

#[derive(Debug, Clone, Deserialize)]
pub struct NativeField {
    pub name: String,
    /// text | password | choice | checkbox
    pub kind: String,
    /// username | password | otp | other: the AutoFill content type.
    pub content: Option<String>,
    pub label: String,
    pub value: Option<String>,
    #[serde(default)]
    pub options: Vec<NativeOption>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NativeOption {
    pub value: String,
    pub label: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NativePrompt {
    pub title: String,
    /// Shown under the title, e.g. the server host.
    pub subtitle: String,
    /// The server's message, if any.
    pub message: Option<String>,
    /// Shown in red under the fields.
    pub error: Option<String>,
    pub fields: Vec<NativeField>,
    pub submit: String,
    pub cancel: String,
    /// Label of the "remember password" checkbox; `None` hides it.
    pub remember_label: Option<String>,
    pub remember: bool,
    /// Label of a link that switches to the official sign-in page.
    pub browser_label: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NativeAnswer {
    /// The sheet stays open and busy until the next `show` or `close`.
    Submit {
        values: HashMap<String, String>,
        remember: bool,
    },
    Cancel,
    Browser,
    /// The sheet was replaced or closed by the app before an answer.
    Closed,
}

#[cfg(not(target_os = "macos"))]
pub async fn show(_app: &AppHandle, _prompt: NativePrompt) -> Result<NativeAnswer, AppError> {
    Err(AppError::new(
        ErrorCode::Internal,
        "native sign-in is only available on macOS",
    ))
}

#[cfg(not(target_os = "macos"))]
pub fn close(_app: &AppHandle) {}

/// Bumped by every show and close. Requests reach the main thread through
/// different paths and may arrive out of order; one that is no longer the
/// latest is dropped there, so a close is never undone by an older show.
#[cfg(target_os = "macos")]
static GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(target_os = "macos")]
pub async fn show(app: &AppHandle, prompt: NativePrompt) -> Result<NativeAnswer, AppError> {
    use std::sync::atomic::Ordering;
    use tauri::Manager;

    let generation = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| AppError::new(ErrorCode::Internal, "main window not found"))?;
    let ns_window = window
        .ns_window()
        .map_err(|e| AppError::new(ErrorCode::Internal, e.to_string()))?
        as usize;
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.run_on_main_thread(move || {
        if GENERATION.load(Ordering::SeqCst) == generation {
            macos::show(ns_window, prompt, tx);
        } else {
            let _ = tx.send(NativeAnswer::Closed);
        }
    })
    .map_err(|e| AppError::new(ErrorCode::Internal, e.to_string()))?;
    rx.await
        .map_err(|_| AppError::new(ErrorCode::Internal, "sign-in sheet unavailable"))
}

#[cfg(target_os = "macos")]
pub fn close(app: &AppHandle) {
    GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let _ = app.run_on_main_thread(macos::close);
}

#[cfg(target_os = "macos")]
mod macos {
    use std::cell::RefCell;
    use std::collections::HashMap;

    use objc2::rc::Retained;
    use objc2::runtime::{AnyObject, NSObject};
    use objc2::{MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
    use objc2_app_kit::{
        NSApplication, NSBackingStoreType, NSBeep, NSButton, NSColor, NSControlSize,
        NSControlStateValueOff, NSControlStateValueOn, NSFont, NSLayoutAttribute,
        NSLayoutConstraintOrientation, NSPanel, NSPopUpButton, NSProgressIndicator,
        NSProgressIndicatorStyle, NSSecureTextField, NSStackView, NSTextContent, NSTextContentType,
        NSTextContentTypeOneTimeCode, NSTextContentTypePassword, NSTextContentTypeUsername,
        NSTextField, NSUserInterfaceLayoutOrientation, NSView, NSWindow, NSWindowStyleMask,
    };
    use objc2_foundation::{NSArray, NSEdgeInsets, NSPoint, NSRect, NSSize, NSString};
    use tokio::sync::oneshot::Sender;

    use super::{NativeAnswer, NativePrompt};

    const FIELD_WIDTH: f64 = 260.0;
    const SUBMIT: isize = 1;
    const CANCEL: isize = 2;
    const BROWSER: isize = 3;

    define_class!(
        // Receives the sheet's button clicks.
        #[unsafe(super(NSObject))]
        #[thread_kind = MainThreadOnly]
        #[name = "BPVPNSignInSheetTarget"]
        struct Target;

        impl Target {
            #[unsafe(method(clicked:))]
            fn clicked(&self, sender: &NSButton) {
                clicked(sender.tag());
            }
        }
    );

    impl Target {
        fn new(mtm: MainThreadMarker) -> Retained<Self> {
            let this = Self::alloc(mtm).set_ivars(());
            // SAFETY: NSObject's designated initializer.
            unsafe { msg_send![super(this), init] }
        }
    }

    enum Control {
        Text {
            field: Retained<NSTextField>,
            /// Cleared when the server asks again (password, code).
            secret: bool,
        },
        Choice(Retained<NSPopUpButton>, Vec<String>),
        Check(Retained<NSButton>),
    }

    impl Control {
        fn view(&self) -> &NSView {
            match self {
                Control::Text { field, .. } => field,
                Control::Choice(p, _) => p,
                Control::Check(b) => b,
            }
        }

        fn value(&self) -> String {
            match self {
                Control::Text { field, .. } => field.stringValue().to_string(),
                Control::Choice(p, vals) => usize::try_from(p.indexOfSelectedItem())
                    .ok()
                    .and_then(|i| vals.get(i).cloned())
                    .unwrap_or_default(),
                Control::Check(b) => {
                    if b.state() == NSControlStateValueOn {
                        "on".into()
                    } else {
                        String::new()
                    }
                }
            }
        }

        fn set_enabled(&self, on: bool) {
            match self {
                Control::Text { field, .. } => field.setEnabled(on),
                Control::Choice(p, _) => p.setEnabled(on),
                Control::Check(b) => b.setEnabled(on),
            }
        }
    }

    struct Sheet {
        parent: Retained<NSWindow>,
        panel: Retained<NSPanel>,
        stack: Retained<NSStackView>,
        /// What the sheet was built from besides values and messages; a prompt
        /// with the same shape updates the sheet in place.
        shape: Vec<String>,
        controls: Vec<(String, Control)>,
        remember: Option<Retained<NSButton>>,
        message: Retained<NSTextField>,
        error: Retained<NSTextField>,
        spinner: Retained<NSProgressIndicator>,
        submit: Retained<NSButton>,
        cancel: Retained<NSButton>,
        browser: Option<Retained<NSButton>>,
        pending: Option<Sender<NativeAnswer>>,
        _target: Retained<Target>,
    }

    thread_local! {
        static SHEET: RefCell<Option<Sheet>> = const { RefCell::new(None) };
        /// The last sheet ended, kept until the next one ends: a sheet may be
        /// ended from its own button's action, which must not free the button
        /// or the action's target while AppKit is still delivering the click.
        static RETIRED: RefCell<Option<Sheet>> = const { RefCell::new(None) };
    }

    fn content_type(name: Option<&str>) -> Option<&'static NSTextContentType> {
        // SAFETY: AppKit constants, valid for the life of the process.
        unsafe {
            match name? {
                "username" => Some(NSTextContentTypeUsername),
                "password" => Some(NSTextContentTypePassword),
                "otp" => Some(NSTextContentTypeOneTimeCode),
                _ => None,
            }
        }
    }

    fn ns(s: &str) -> Retained<NSString> {
        NSString::from_str(s)
    }

    fn fixed_width(view: &NSView) {
        view.widthAnchor()
            .constraintEqualToConstant(FIELD_WIDTH)
            .setActive(true);
    }

    fn wrapping_label(text: &str, mtm: MainThreadMarker) -> Retained<NSTextField> {
        let l = NSTextField::wrappingLabelWithString(&ns(text), mtm);
        l.setPreferredMaxLayoutWidth(FIELD_WIDTH);
        fixed_width(&l);
        l
    }

    fn checkbox(title: &str, on: bool, mtm: MainThreadMarker) -> Retained<NSButton> {
        // SAFETY: no target or action.
        let b = unsafe { NSButton::checkboxWithTitle_target_action(&ns(title), None, None, mtm) };
        b.setState(if on {
            NSControlStateValueOn
        } else {
            NSControlStateValueOff
        });
        b
    }

    fn button(
        title: &str,
        tag: isize,
        target: &Target,
        mtm: MainThreadMarker,
    ) -> Retained<NSButton> {
        // SAFETY: `clicked:` takes the sender; the target outlives the sheet.
        let b = unsafe {
            NSButton::buttonWithTitle_target_action(
                &ns(title),
                Some(target as &AnyObject),
                Some(sel!(clicked:)),
                mtm,
            )
        };
        b.setTag(tag);
        b
    }

    fn set_text(label: &NSTextField, text: Option<&str>) {
        label.setStringValue(&ns(text.unwrap_or("")));
        label.setHidden(text.is_none_or(str::is_empty));
    }

    pub fn show(ns_window: usize, prompt: NativePrompt, tx: Sender<NativeAnswer>) {
        let Some(mtm) = MainThreadMarker::new() else {
            return;
        };
        // SAFETY: the pointer came from Tauri's live main window, and we are
        // on the main thread, where AppKit objects may be used.
        let Some(parent) = (unsafe { Retained::retain(ns_window as *mut NSWindow) }) else {
            return;
        };
        let shape = shape_of(&prompt);
        SHEET.with_borrow_mut(|slot| {
            let reuse = slot.as_ref().is_some_and(|s| s.shape == shape);
            if !reuse && let Some(old) = slot.take() {
                end(old);
            }
            match slot {
                Some(s) => update(s, &prompt),
                None => *slot = Some(build(parent, shape, &prompt, mtm)),
            }
            let s = slot.as_mut().expect("sheet");
            if let Some(old) = s.pending.replace(tx) {
                let _ = old.send(NativeAnswer::Closed);
            }
            set_busy(s, false);
            focus(s);
        });
    }

    fn shape_of(p: &NativePrompt) -> Vec<String> {
        let mut shape = vec![
            p.title.clone(),
            p.submit.clone(),
            p.cancel.clone(),
            format!("{:?}", p.remember_label),
            format!("{:?}", p.browser_label),
        ];
        for f in &p.fields {
            let options: Vec<&str> = f.options.iter().map(|o| o.label.as_str()).collect();
            shape.push(format!("{}|{}|{}|{:?}", f.name, f.kind, f.label, options));
        }
        shape
    }

    pub fn close() {
        if let Some(s) = SHEET.with_borrow_mut(Option::take) {
            end(s);
        }
    }

    fn end(mut s: Sheet) {
        if let Some(tx) = s.pending.take() {
            let _ = tx.send(NativeAnswer::Closed);
        }
        // SAFETY: stopping a spinner has no preconditions.
        unsafe { s.spinner.stopAnimation(None) };
        s.parent.endSheet(&s.panel);
        s.panel.orderOut(None);
        RETIRED.with_borrow_mut(|r| *r = Some(s));
    }

    fn clicked(tag: isize) {
        SHEET.with_borrow_mut(|slot| {
            let Some(s) = slot.as_mut() else {
                return;
            };
            match tag {
                SUBMIT => {
                    // Every field but a checkbox needs a value.
                    if let Some((_, c)) = s.controls.iter().find(|(_, c)| {
                        !matches!(c, Control::Check(_)) && c.value().trim().is_empty()
                    }) {
                        NSBeep();
                        s.panel.makeFirstResponder(Some(c.view()));
                        return;
                    }
                    let values: HashMap<String, String> = s
                        .controls
                        .iter()
                        .map(|(n, c)| (n.clone(), c.value()))
                        .collect();
                    let remember = s
                        .remember
                        .as_ref()
                        .is_some_and(|b| b.state() == NSControlStateValueOn);
                    set_text(&s.error, None);
                    set_busy(s, true);
                    resize(s);
                    if let Some(tx) = s.pending.take() {
                        let _ = tx.send(NativeAnswer::Submit { values, remember });
                    }
                }
                CANCEL | BROWSER => {
                    let answer = if tag == CANCEL {
                        NativeAnswer::Cancel
                    } else {
                        NativeAnswer::Browser
                    };
                    let Some(mut s) = slot.take() else {
                        return;
                    };
                    if let Some(tx) = s.pending.take() {
                        let _ = tx.send(answer);
                    }
                    end(s);
                }
                _ => {}
            }
        });
    }

    fn set_busy(s: &Sheet, busy: bool) {
        for (_, c) in &s.controls {
            c.set_enabled(!busy);
        }
        if let Some(b) = &s.remember {
            b.setEnabled(!busy);
        }
        s.submit.setEnabled(!busy);
        // The answer is already on its way; cancelling now could not reach
        // the app, so wait for the result.
        s.cancel.setEnabled(!busy);
        if let Some(b) = &s.browser {
            b.setEnabled(!busy);
        }
        // SAFETY: starting or stopping a spinner has no preconditions.
        unsafe {
            if busy {
                s.spinner.startAnimation(None);
            } else {
                s.spinner.stopAnimation(None);
            }
        }
    }

    /// Focuses the first empty field.
    fn focus(s: &Sheet) {
        if let Some((_, c)) = s
            .controls
            .iter()
            .find(|(_, c)| matches!(c, Control::Text { .. }) && c.value().is_empty())
        {
            s.panel.makeFirstResponder(Some(c.view()));
        }
    }

    fn resize(s: &Sheet) {
        s.panel.setContentSize(s.stack.fittingSize());
    }

    /// Shows a prompt with the same fields again, e.g. after a rejected answer.
    fn update(s: &mut Sheet, p: &NativePrompt) {
        set_text(&s.message, p.message.as_deref());
        set_text(&s.error, p.error.as_deref());
        for f in &p.fields {
            if let Some((_, Control::Text { field, secret })) =
                s.controls.iter().find(|(n, _)| n == &f.name)
            {
                match &f.value {
                    Some(v) => field.setStringValue(&ns(v)),
                    None if *secret => field.setStringValue(&ns("")),
                    None => {}
                }
            }
        }
        resize(s);
    }

    fn small_label(text: &str, color: &NSColor, mtm: MainThreadMarker) -> Retained<NSTextField> {
        let l = wrapping_label(text, mtm);
        l.setTextColor(Some(color));
        l.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        l
    }

    fn build(
        parent: Retained<NSWindow>,
        shape: Vec<String>,
        p: &NativePrompt,
        mtm: MainThreadMarker,
    ) -> Sheet {
        let target = Target::new(mtm);
        let stack = NSStackView::stackViewWithViews(&NSArray::new(), mtm);
        stack.setOrientation(NSUserInterfaceLayoutOrientation::Vertical);
        stack.setAlignment(NSLayoutAttribute::Leading);
        stack.setSpacing(8.0);
        stack.setEdgeInsets(NSEdgeInsets {
            top: 20.0,
            left: 20.0,
            bottom: 16.0,
            right: 20.0,
        });

        let title = NSTextField::labelWithString(&ns(&p.title), mtm);
        title.setFont(Some(&NSFont::boldSystemFontOfSize(13.0)));
        stack.addArrangedSubview(&title);
        stack.setCustomSpacing_afterView(4.0, &title);
        let subtitle = small_label(&p.subtitle, &NSColor::secondaryLabelColor(), mtm);
        stack.addArrangedSubview(&subtitle);
        stack.setCustomSpacing_afterView(14.0, &subtitle);
        let message = small_label("", &NSColor::secondaryLabelColor(), mtm);
        set_text(&message, p.message.as_deref());
        stack.addArrangedSubview(&message);
        stack.setCustomSpacing_afterView(14.0, &message);

        let mut controls: Vec<(String, Control)> = Vec::new();
        for f in &p.fields {
            match f.kind.as_str() {
                "checkbox" => {
                    let b = checkbox(&f.label, f.value.as_deref() == Some("on"), mtm);
                    stack.addArrangedSubview(&b);
                    controls.push((f.name.clone(), Control::Check(b)));
                }
                "choice" => {
                    let label = NSTextField::labelWithString(&ns(&f.label), mtm);
                    stack.addArrangedSubview(&label);
                    stack.setCustomSpacing_afterView(4.0, &label);
                    let popup = NSPopUpButton::initWithFrame_pullsDown(
                        NSPopUpButton::alloc(mtm),
                        NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(FIELD_WIDTH, 26.0)),
                        false,
                    );
                    for o in &f.options {
                        popup.addItemWithTitle(&ns(&o.label));
                    }
                    if let Some(i) = f
                        .value
                        .as_ref()
                        .and_then(|v| f.options.iter().position(|o| &o.value == v))
                    {
                        popup.selectItemAtIndex(i as isize);
                    }
                    fixed_width(&popup);
                    stack.addArrangedSubview(&popup);
                    let values = f.options.iter().map(|o| o.value.clone()).collect();
                    controls.push((f.name.clone(), Control::Choice(popup, values)));
                }
                kind => {
                    let label = NSTextField::labelWithString(&ns(&f.label), mtm);
                    stack.addArrangedSubview(&label);
                    stack.setCustomSpacing_afterView(4.0, &label);
                    let rect = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(FIELD_WIDTH, 22.0));
                    let secret = kind == "password" || f.content.as_deref() == Some("otp");
                    let field: Retained<NSTextField> = if kind == "password" {
                        Retained::into_super(NSSecureTextField::initWithFrame(
                            NSSecureTextField::alloc(mtm),
                            rect,
                        ))
                    } else {
                        NSTextField::initWithFrame(NSTextField::alloc(mtm), rect)
                    };
                    field.setContentType(content_type(f.content.as_deref()));
                    if let Some(v) = &f.value {
                        field.setStringValue(&ns(v));
                    }
                    fixed_width(&field);
                    stack.addArrangedSubview(&field);
                    controls.push((f.name.clone(), Control::Text { field, secret }));
                }
            }
        }
        let remember = p.remember_label.as_deref().map(|l| {
            let b = checkbox(l, p.remember, mtm);
            b.setFont(Some(&NSFont::systemFontOfSize(11.0)));
            stack.addArrangedSubview(&b);
            b
        });

        let error = small_label("", &NSColor::systemRedColor(), mtm);
        set_text(&error, p.error.as_deref());
        stack.addArrangedSubview(&error);
        stack.setCustomSpacing_afterView(16.0, &error);
        if let Some(b) = &remember {
            stack.setCustomSpacing_afterView(10.0, b);
        }

        // Spinner, then the buttons pushed to the trailing edge.
        let spinner = NSProgressIndicator::initWithFrame(
            NSProgressIndicator::alloc(mtm),
            NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(16.0, 16.0)),
        );
        spinner.setStyle(NSProgressIndicatorStyle::Spinning);
        spinner.setControlSize(NSControlSize::Small);
        spinner.setDisplayedWhenStopped(false);
        let spacer = NSView::new(mtm);
        spacer.setContentHuggingPriority_forOrientation(
            1.0,
            NSLayoutConstraintOrientation::Horizontal,
        );
        let cancel = button(&p.cancel, CANCEL, &target, mtm);
        cancel.setKeyEquivalent(&ns("\u{1b}"));
        let submit = button(&p.submit, SUBMIT, &target, mtm);
        submit.setKeyEquivalent(&ns("\r"));
        let views: [&NSView; 4] = [&spinner, &spacer, &cancel, &submit];
        let row = NSStackView::stackViewWithViews(&NSArray::from_slice(&views), mtm);
        row.setOrientation(NSUserInterfaceLayoutOrientation::Horizontal);
        row.setSpacing(8.0);
        fixed_width(&row);
        stack.addArrangedSubview(&row);

        // "Sign in on the official page", as a small centered link.
        let browser = p.browser_label.as_deref().map(|l| {
            let b = button(l, BROWSER, &target, mtm);
            b.setBordered(false);
            b.setContentTintColor(Some(&NSColor::linkColor()));
            b.setFont(Some(&NSFont::systemFontOfSize(11.0)));
            fixed_width(&b);
            stack.addArrangedSubview(&b);
            b
        });

        // SAFETY: a plain titled panel; `Sheet` keeps it alive, so it must not
        // release itself on close.
        let panel = unsafe {
            let panel = NSPanel::initWithContentRect_styleMask_backing_defer(
                NSPanel::alloc(mtm),
                NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(300.0, 200.0)),
                NSWindowStyleMask::Titled,
                NSBackingStoreType::Buffered,
                false,
            );
            panel.setReleasedWhenClosed(false);
            panel
        };
        panel.setContentView(Some(&stack));
        let sheet = Sheet {
            parent,
            panel,
            stack,
            shape,
            controls,
            remember,
            message,
            error,
            spinner,
            submit,
            cancel,
            browser,
            pending: None,
            _target: target,
        };
        resize(&sheet);
        // AutoFill only offers credentials in the key window of the active app.
        NSApplication::sharedApplication(mtm).activate();
        sheet.parent.makeKeyAndOrderFront(None);
        sheet
            .parent
            .beginSheet_completionHandler(&sheet.panel, None);
        sheet
    }
}
