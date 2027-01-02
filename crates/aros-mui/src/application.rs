use crate::{Error, Object, classes::Application};
use aros_mui_sys::{
    MUIM_Application_NewInput, MUIP_Application_NewInput, MUIV_Application_ReturnID_Quit, Stacked,
};

/// The signal of Ctrl-C.
const BREAK: u32 = 1 << 12;

/// Decision returned by an [`Application`](crate::classes::Application) event handler.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoopControl {
    /// Keep waiting for input after this event.
    Continue,
    /// End the loop and report this event.
    Exit,
}

/// Reason [`Object::run`](crate::Object::run) returned from the native
/// Application input loop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoopExit {
    /// MUI returned its reserved quit ID, or the program was asked to end with Ctrl-C.
    Quit,
    /// The event handler requested exit for this nonzero return ID.
    Handler(u32),
    /// The event handler requested exit for these signals (since 0.7.0). Only
    /// [`Object::run_with_signals`](crate::Object::run_with_signals) reports this.
    Signals(u32),
}

/// What [`Object::run_with_signals`](crate::Object::run_with_signals) reports (since 0.7.0).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoopEvent {
    /// A nonzero return ID other than `QUIT`.
    ReturnId(u32),
    /// These of the requested signals arrived.
    Signals(u32),
}

impl Object<'_, Application> {
    /// Runs this wrapper's MUI Application input loop.
    ///
    /// MUI-owned signals are waited through the same task-affine AROS runtime
    /// context that owns this object scope. Return IDs other than `QUIT` are
    /// delivered to `handler`; zero means there is no return ID to deliver.
    ///
    /// The loop ends when MUI returns `QUIT`, when the program gets Ctrl-C,
    /// which is also how Exchange ends a program (since 0.7.0), or when
    /// `handler` returns [`LoopControl::Exit`]. The Application and its scope
    /// remain live for the duration of the call.
    ///
    /// Use [`run_with_signals`](Self::run_with_signals) to wait for a timer, a
    /// message port or a device at the same time.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// # use aros_mui::{
    /// #     LoopControl, LoopExit, Mui,
    /// #     attributes::ApplicationBase,
    /// #     classes::Application,
    /// # };
    /// let mui = Mui::open(context)?;
    /// let exit = mui.scope(|scope| {
    ///     let app = scope.builder::<Application>().with::<ApplicationBase>(c"EXAMPLE")?.build()?;
    ///     // The handler sees every return ID except QUIT, which ends the loop itself.
    ///     app.run(|id| if id == 42 { LoopControl::Exit } else { LoopControl::Continue })
    /// })?;
    /// match exit {
    ///     LoopExit::Quit => { /* MUI reported QUIT */ }
    ///     LoopExit::Handler(id) => { assert_eq!(id, 42) }
    ///     LoopExit::Signals(_) => { /* only run_with_signals waits for signals */ }
    /// }
    /// mui.close()?;
    /// ```
    pub fn run(self, mut handler: impl FnMut(u32) -> LoopControl) -> Result<LoopExit, Error> {
        self.run_with_signals(0, |event| match event {
            LoopEvent::ReturnId(id) => handler(id),
            LoopEvent::Signals(_) => LoopControl::Continue,
        })
    }

    /// Runs the input loop and also waits for the signals in `signals` (since 0.7.0).
    ///
    /// The mask comes from the `signal_mask` of what the program waits for, for
    /// example a timer, an ARexx port, a serial port or a sound. Masks are
    /// combined with `|`. When at least one of these signals arrives, `handler`
    /// gets [`LoopEvent::Signals`] with those that did. It then looks at the
    /// object the signal belongs to. A signal can arrive without anything to do,
    /// and one signal can stand for several messages.
    ///
    /// The handler may use all objects of the scope, for example to show what has
    /// arrived.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// # use aros_mui::{LoopControl, LoopEvent, Object, classes::Application};
    /// # fn example(app: Object<'_, Application>, port: &aros_workbench::AppPort<'_, '_>) -> Result<(), aros_mui::Error> {
    /// app.run_with_signals(port.signal_mask(), |event| {
    ///     match event {
    ///         LoopEvent::ReturnId(_id) => { /* a button */ }
    ///         LoopEvent::Signals(_) => { /* take the messages from the port */ }
    ///     }
    ///     LoopControl::Continue
    /// })?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::NativeOperation`] if MUI has nothing to wait for, and [`Error::Aros`] if waiting
    /// fails.
    pub fn run_with_signals(
        self,
        signals: u32,
        mut handler: impl FnMut(LoopEvent) -> LoopControl,
    ) -> Result<LoopExit, Error> {
        // Zero lets MUI look at all of its ports, and otherwise it only looks at those whose
        // signal arrived.
        let mut word = 0u32;
        loop {
            let mut message = MUIP_Application_NewInput {
                MethodID: Stacked::new(MUIM_Application_NewInput),
                signal: Stacked::new(&mut word),
            };
            let return_id = {
                let _call = self.scope().enter();
                // SAFETY: the typed Application and in/out word belong to this
                // live scope and the generated message has the pinned ABI layout.
                unsafe {
                    aros_sys::do_method_a(
                        self.raw().as_ptr().cast(),
                        core::ptr::addr_of_mut!(message).cast(),
                    ) as u32
                }
            };
            if return_id == MUIV_Application_ReturnID_Quit {
                return Ok(LoopExit::Quit);
            }
            if return_id != 0 && handler(LoopEvent::ReturnId(return_id)) == LoopControl::Exit {
                return Ok(LoopExit::Handler(return_id));
            }
            if return_id != 0 {
                // There may be more IDs, and MUI does not signal for them.
                word = 0;
                continue;
            }
            if word == 0 {
                return Err(Error::NativeOperation);
            }
            word = aros::wait_signals(self.scope().context(), word | signals | BREAK)?;
            if word & BREAK != 0 {
                return Ok(LoopExit::Quit);
            }
            let arrived = word & signals;
            if arrived != 0 && handler(LoopEvent::Signals(arrived)) == LoopControl::Exit {
                return Ok(LoopExit::Signals(arrived));
            }
        }
    }
}
