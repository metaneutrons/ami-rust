//! The beginnings of the structures of `libraries/mui.h` that a widget reads.
//!
//! The tests compare them with the complete ones of `aros_sys::ndk`.
use core::ffi::c_void;

#[repr(C)]
pub(crate) struct MinMax {
    pub(crate) min_width: i16,
    pub(crate) min_height: i16,
    pub(crate) max_width: i16,
    pub(crate) max_height: i16,
    pub(crate) default_width: i16,
    pub(crate) default_height: i16,
}

#[repr(C)]
pub(crate) struct AreaData {
    pub(crate) render_info: *mut RenderInfo,
    background: *mut c_void,
    pub(crate) font: *mut TextFont,
    min_max: MinMax,
    pub(crate) left: i16,
    pub(crate) top: i16,
    pub(crate) width: i16,
    pub(crate) height: i16,
    pub(crate) add_left: i8,
    pub(crate) add_top: i8,
    pub(crate) sub_width: i8,
    pub(crate) sub_height: i8,
}

#[repr(C)]
pub(crate) struct RenderInfo {
    pub(crate) window_object: *mut c_void,
    screen: *mut c_void,
    draw_info: *mut c_void,
    pub(crate) pens: *mut u16,
    window: *mut c_void,
    pub(crate) rastport: *mut c_void,
}

#[repr(C)]
pub(crate) struct TextFont {
    message: [*mut c_void; MESSAGE_WORDS],
    pub(crate) height: u16,
    style: u8,
    flags: u8,
    pub(crate) width: u16,
    pub(crate) baseline: u16,
}

/// The size of `struct Message` in pointers.
const MESSAGE_WORDS: usize = 6;

#[repr(C)]
pub(crate) struct IntuiMessage {
    message: [*mut c_void; MESSAGE_WORDS],
    pub(crate) class: u32,
    pub(crate) code: u16,
    pub(crate) qualifier: u16,
    address: *mut c_void,
    pub(crate) mouse_x: i16,
    pub(crate) mouse_y: i16,
}

#[repr(C)]
pub(crate) struct EventHandler {
    pub(crate) node: [*mut c_void; 2],
    pub(crate) reserved: i8,
    pub(crate) priority: i8,
    pub(crate) flags: u16,
    pub(crate) object: *mut c_void,
    pub(crate) class: *mut c_void,
    pub(crate) events: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use aros_sys::ndk;
    use core::mem::{offset_of, size_of};

    #[test]
    fn the_structures_match_the_headers() {
        assert_eq!(size_of::<MinMax>(), size_of::<ndk::MUI_MinMax>());
        assert_eq!(
            offset_of!(MinMax, max_width),
            offset_of!(ndk::MUI_MinMax, MaxWidth)
        );
        assert_eq!(
            offset_of!(MinMax, default_width),
            offset_of!(ndk::MUI_MinMax, DefWidth)
        );
        assert_eq!(
            offset_of!(AreaData, render_info),
            offset_of!(ndk::MUI_AreaData, mad_RenderInfo)
        );
        assert_eq!(
            offset_of!(AreaData, font),
            offset_of!(ndk::MUI_AreaData, mad_Font)
        );
        assert_eq!(
            offset_of!(AreaData, left),
            offset_of!(ndk::MUI_AreaData, mad_Box)
        );
        assert_eq!(
            offset_of!(AreaData, add_left),
            offset_of!(ndk::MUI_AreaData, mad_addleft)
        );
        assert_eq!(
            offset_of!(AreaData, add_top),
            offset_of!(ndk::MUI_AreaData, mad_addtop)
        );
        assert_eq!(
            offset_of!(AreaData, sub_width),
            offset_of!(ndk::MUI_AreaData, mad_subwidth)
        );
        assert_eq!(
            offset_of!(AreaData, sub_height),
            offset_of!(ndk::MUI_AreaData, mad_subheight)
        );
        assert_eq!(
            offset_of!(RenderInfo, window_object),
            offset_of!(ndk::MUI_RenderInfo, mri_WindowObject)
        );
        assert_eq!(
            offset_of!(RenderInfo, pens),
            offset_of!(ndk::MUI_RenderInfo, mri_Pens)
        );
        assert_eq!(
            offset_of!(RenderInfo, rastport),
            offset_of!(ndk::MUI_RenderInfo, mri_RastPort)
        );
        assert_eq!(
            offset_of!(TextFont, height),
            offset_of!(ndk::TextFont, tf_YSize)
        );
        assert_eq!(
            offset_of!(TextFont, width),
            offset_of!(ndk::TextFont, tf_XSize)
        );
        assert_eq!(
            offset_of!(TextFont, baseline),
            offset_of!(ndk::TextFont, tf_Baseline)
        );
        assert_eq!(
            offset_of!(IntuiMessage, class),
            offset_of!(ndk::IntuiMessage, Class)
        );
        assert_eq!(
            offset_of!(IntuiMessage, code),
            offset_of!(ndk::IntuiMessage, Code)
        );
        assert_eq!(
            offset_of!(IntuiMessage, qualifier),
            offset_of!(ndk::IntuiMessage, Qualifier)
        );
        assert_eq!(
            offset_of!(IntuiMessage, mouse_x),
            offset_of!(ndk::IntuiMessage, MouseX)
        );
        assert_eq!(
            offset_of!(IntuiMessage, mouse_y),
            offset_of!(ndk::IntuiMessage, MouseY)
        );
        assert_eq!(
            size_of::<EventHandler>(),
            size_of::<ndk::MUI_EventHandlerNode>()
        );
        assert_eq!(
            offset_of!(EventHandler, flags),
            offset_of!(ndk::MUI_EventHandlerNode, ehn_Flags)
        );
        assert_eq!(
            offset_of!(EventHandler, object),
            offset_of!(ndk::MUI_EventHandlerNode, ehn_Object)
        );
        assert_eq!(
            offset_of!(EventHandler, class),
            offset_of!(ndk::MUI_EventHandlerNode, ehn_Class)
        );
        assert_eq!(
            offset_of!(EventHandler, events),
            offset_of!(ndk::MUI_EventHandlerNode, ehn_Events)
        );
    }
}
