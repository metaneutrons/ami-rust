//! Joysticks, game pads and mice on `lowlevel.library`.

use aros::{BytePath, Context, Library};
use aros_sys as sys;

use crate::{Error, base};

/// The pressed buttons of a game controller.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Buttons {
    /// The red button, which is the fire button of a joystick.
    pub red: bool,
    /// The blue button, the second one of a joystick.
    pub blue: bool,
    /// The green button.
    pub green: bool,
    /// The yellow button.
    pub yellow: bool,
    /// The button at the back right.
    pub forward: bool,
    /// The button at the back left.
    pub reverse: bool,
    /// The play or pause button.
    pub play: bool,
}

/// The directions in which a stick is held.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Directions {
    /// Up.
    pub up: bool,
    /// Down.
    pub down: bool,
    /// Left.
    pub left: bool,
    /// Right.
    pub right: bool,
}

/// What is connected to a port and how it is held.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PortState {
    /// Nothing is connected, or the system has no driver for it.
    Nothing,
    /// A game controller or pad.
    Controller(Directions, Buttons),
    /// A joystick.
    Joystick(Directions, Buttons),
    /// A mouse, with counters that go round after 255.
    Mouse {
        /// The horizontal counter.
        x: u8,
        /// The vertical counter.
        y: u8,
        /// The buttons: red is the left one, blue the right one and play the middle one.
        buttons: Buttons,
    },
    /// Something that the system does not know.
    Unknown,
}

impl PortState {
    const fn new(state: u32) -> Self {
        const fn bit(state: u32, number: u32) -> bool {
            state & 1 << number != 0
        }
        let directions = Directions {
            right: bit(state, 0),
            left: bit(state, 1),
            down: bit(state, 2),
            up: bit(state, 3),
        };
        let buttons = Buttons {
            play: bit(state, 17),
            reverse: bit(state, 18),
            forward: bit(state, 19),
            green: bit(state, 20),
            yellow: bit(state, 21),
            red: bit(state, 22),
            blue: bit(state, 23),
        };
        match state >> 28 {
            0 => Self::Nothing,
            1 => Self::Controller(directions, buttons),
            2 => Self::Mouse {
                x: state as u8,
                y: (state >> 8) as u8,
                buttons,
            },
            3 => Self::Joystick(directions, buttons),
            _ => Self::Unknown,
        }
    }
}

/// Reads joysticks and game pads.
///
/// AROS itself has no driver for the old joystick ports. The USB stack supplies the state of USB
/// pads and sticks, once the user has assigned one to a port in its settings. Without it every port
/// reports [`PortState::Nothing`].
pub struct Joysticks<'ctx> {
    library: Library<'ctx>,
}

impl<'ctx> Joysticks<'ctx> {
    /// Opens `lowlevel.library`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the system does not have it.
    pub fn open(context: &'ctx Context) -> Result<Self, Error> {
        let name = BytePath::new(b"lowlevel.library")?;
        Ok(Self {
            library: Library::open(context, &name, 40)?,
        })
    }

    /// Reads a port, 0 to 3. Port 1 is the one for the first joystick, port 0 the one of the mouse.
    /// Call it once for each frame of a game.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for another port.
    pub fn read(&self, port: u32) -> Result<PortState, Error> {
        if port > 3 {
            return Err(Error::Invalid);
        }
        // SAFETY: the library is open and the port exists.
        Ok(PortState::new(unsafe {
            sys::lowlevel::read_joy_port(base(&self.library)?, port)
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_the_states() {
        assert_eq!(PortState::new(0), PortState::Nothing);
        let PortState::Joystick(directions, buttons) = PortState::new(3 << 28 | 1 << 22 | 0b1001)
        else {
            panic!()
        };
        assert!(directions.up && directions.right && !directions.down && !directions.left);
        assert_eq!(
            buttons,
            Buttons {
                red: true,
                ..Buttons::default()
            }
        );
        let PortState::Controller(_, buttons) = PortState::new(1 << 28 | 0xfe << 16) else {
            panic!()
        };
        assert!(buttons.play && buttons.reverse && buttons.forward && buttons.green);
        assert!(buttons.yellow && buttons.red && buttons.blue);
        assert_eq!(
            PortState::new(2 << 28 | 0x1234),
            PortState::Mouse {
                x: 0x34,
                y: 0x12,
                buttons: Buttons::default()
            }
        );
        assert_eq!(PortState::new(4 << 28), PortState::Unknown);
    }
}
