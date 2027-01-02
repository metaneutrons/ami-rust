/* Native x86-64 AROS ABI-v1 bridge. External AROS SDK contracts retain upstream rights. */
#ifndef AMI_RUST_SDK_H
#define AMI_RUST_SDK_H
#include <stdint.h>
#include <stddef.h>
typedef struct { int32_t kind; int64_t native; } SdkError;
typedef struct { size_t blocks, backing_charge, peak_charge, files, libraries, ports, signals, messages, refusals, devices, requests, directories, rastports, bitmaps, windows, pubscreens, aslrequests, locales, catalogs, icons, wbports, wbobjects; } SdkStats;
/* Window geometry as the bridge reads it from struct Window. */
typedef struct { int32_t left, top, width, height, border_left, border_top, border_right, border_bottom, mouse_x, mouse_y, screen_width, screen_height; uint32_t signal_mask; void *rastport; } SdkWindowInfo;
/* The fields of a locale the bridge reads from struct Locale. */
typedef struct { const char *locale_name, *language_name, *preferred[10]; int32_t gmt_offset; } SdkLocaleInfo;
/* A disk object as the bridge reads it. */
typedef struct { int32_t kind, stack_size, x, y; const char *default_tool; const char *const *tool_types; } SdkIconInfo;
/* One Workbench application message, decoded and replied to. */
typedef struct { uint32_t type, class_, num_args; int32_t total_args; int16_t mouse_x, mouse_y; uint32_t seconds, micros; uint64_t id, user_data; } SdkAppMessage;
/* One IDCMP message, decoded and replied to. */
typedef struct { uint32_t class_; uint16_t code, qualifier; int16_t x, y; uint32_t seconds, micros, id; int32_t value; } SdkIntuiEvent;
/* A text that need not end with a NUL byte. */
typedef struct { const uint8_t *text; size_t length; } SdkText;
/* A line of a menu: kind 1 is a menu, 2 an entry of it, 3 an entry of the entry before. */
typedef struct { uint8_t kind, flags, key; uint32_t id, exclude; SdkText text; } SdkMenuLine;
#define SDK_MENU_DISABLED 1
#define SDK_MENU_CHECKABLE 2
#define SDK_MENU_CHECKED 4
#define SDK_MENU_BAR 8
/* A gadget; which of the numbers counts depends on the kind (SDK_GADGET_*). */
typedef struct { int32_t kind, left, top, width, height; uint32_t id, flags; int32_t value, minimum, maximum, visible; SdkText label, text; const SdkText *items; size_t item_count; } SdkGadget;
#define SDK_GADGET_BUTTON 0
#define SDK_GADGET_CHECKBOX 1
#define SDK_GADGET_CYCLE 2
#define SDK_GADGET_RADIO 3
#define SDK_GADGET_LIST 4
#define SDK_GADGET_STRING 5
#define SDK_GADGET_INTEGER 6
#define SDK_GADGET_SLIDER 7
#define SDK_GADGET_SCROLLER 8
#define SDK_GADGET_TEXT 9
#define SDK_GADGET_DISABLED 1
#define SDK_GADGET_READ_ONLY 2
#define SDK_GADGET_VERTICAL 4
#define SDK_GADGET_PLACE_SHIFT 4   /* then 0 as usual, 1 left, 2 right, 3 above, 4 below */
typedef struct { int32_t width, height, depth; uint32_t mode, flags; SdkText title, name; } SdkScreen;
#define SDK_SCREEN_BEHIND 1
#define SDK_SCREEN_QUIET 2
#define SDK_SCREEN_AUTOSCROLL 4
typedef struct { int32_t width, height, depth, bar_height, font_height, mouse_x, mouse_y; uint16_t pens[9]; } SdkScreenInfo;
/* One directory entry; the layout is checked against the Rust declaration. */
typedef struct { uint64_t size;uint32_t protection,name_length;int32_t entry_type,directory_type,days,minutes,ticks;uint32_t size_exact,comment_length;uint8_t name[108],comment[80]; } SdkEntry;
/* What a file system reports about its volume. */
typedef struct { uint64_t blocks,blocks_used;uint32_t bytes_per_block;int32_t state,disk_type; } SdkVolume;

/* Shared checked layout arithmetic for the native allocator and host tests. */
#define AMI_SDK_MIN_ALLOCATION_ALIGNMENT ((size_t)8)
#define AMI_SDK_MAX_ALLOCATION_ALIGNMENT ((size_t)4096)
typedef struct {
 size_t payload, alignment, header_size, total, charge;
} AmiSdkAllocationLayout;

static inline int ami_sdk_allocation_alignment_valid(size_t alignment) {
 return alignment && !(alignment & (alignment - 1)) &&
        alignment <= AMI_SDK_MAX_ALLOCATION_ALIGNMENT;
}

static inline int ami_sdk_allocation_layout(size_t size,size_t alignment,
                                             size_t header_size,
                                             AmiSdkAllocationLayout *layout) {
 if(!layout || !ami_sdk_allocation_alignment_valid(alignment))return 0;
 size_t effective=alignment<AMI_SDK_MIN_ALLOCATION_ALIGNMENT?
                   AMI_SDK_MIN_ALLOCATION_ALIGNMENT:alignment;
 size_t payload=size?size:1;
#ifdef PTRDIFF_MAX
 size_t max_total=(size_t)PTRDIFF_MAX;
#else
 /* Older AROS SDK headers expose size_t but not the C99 PTRDIFF_MAX macro. */
 size_t max_total=SIZE_MAX>>1;
#endif
 size_t alignment_padding=effective-1;
 if(header_size>max_total || alignment_padding>max_total-header_size)return 0;
 size_t overhead=header_size+alignment_padding;
 if(payload>max_total-overhead)return 0;
 size_t total=overhead+payload;
 if(total>(SIZE_MAX-(size_t)128)/(size_t)2)return 0;
 layout->payload=payload;
 layout->alignment=effective;
 layout->header_size=header_size;
 layout->total=total;
 layout->charge=(size_t)2*total+(size_t)128;
 return 1;
}

static inline int ami_sdk_allocation_add_charge(size_t current,size_t charge,
                                                 size_t *next) {
 if(!next || charge>SIZE_MAX-current)return 0;
 *next=current+charge;
 return 1;
}

static inline int ami_sdk_allocation_user_address(uintptr_t base,
                                                   const AmiSdkAllocationLayout *layout,
                                                   uintptr_t *user_address) {
 if(!layout || !user_address || layout->alignment<AMI_SDK_MIN_ALLOCATION_ALIGNMENT ||
    !ami_sdk_allocation_alignment_valid(layout->alignment))return 0;
 uintptr_t total=(uintptr_t)layout->total;
 uintptr_t header=(uintptr_t)layout->header_size;
 uintptr_t payload=(uintptr_t)layout->payload;
 if((size_t)total!=layout->total || (size_t)header!=layout->header_size ||
    (size_t)payload!=layout->payload || header>total ||
    total>UINTPTR_MAX-base)return 0;
 uintptr_t start=base+header;
 uintptr_t mask=(uintptr_t)(layout->alignment-1);
 uintptr_t padding=((uintptr_t)0-start)&mask;
 if(padding>UINTPTR_MAX-start)return 0;
 uintptr_t aligned=start+padding;
 if(aligned<base)return 0;
 uintptr_t offset=aligned-base;
 if(offset>total || payload>total-offset)return 0;
 *user_address=aligned;
 return 1;
}

int sdk_begin(int argc, char **argv);
int sdk_end(void);
uint64_t sdk_context(void);
void *sdk_proc_window_set(void *);
long sdk_path_name(const char *,char *,size_t);
long sdk_fd_name(int,char *,size_t);
int sdk_path_is_softlink(const char *);
long sdk_set_file_date(const char *,uint32_t);
long sdk_path_read_link(const char *,char *,size_t);
long sdk_path_make_link(const char *,const char *,int);
int sdk_file_lock(const char *,const void *,int,int);
void sdk_file_unlock(const void *);
long sdk_program_path(char *,size_t);
void sdk_proc_streams(uintptr_t *,uintptr_t *,uintptr_t *);
long sdk_proc_run(const char *,const char *,const char *,const char *,const char *,uintptr_t,uintptr_t,uintptr_t,int32_t *);
int sdk_net_probe(void);
int64_t sdk_net_socket(int,int);
int sdk_net_close(int64_t);
int sdk_net_bind(int64_t,const void *,int);
int sdk_net_listen(int64_t,int);
int64_t sdk_net_accept(int64_t,void *,int *,int64_t);
int sdk_net_connect(int64_t,const void *,int,int64_t);
int64_t sdk_net_send(int64_t,const void *,size_t,int,int64_t);
int64_t sdk_net_recv(int64_t,void *,size_t,int,int64_t);
int64_t sdk_net_sendto(int64_t,const void *,size_t,int,const void *,int,int64_t);
int64_t sdk_net_recvfrom(int64_t,void *,size_t,int,void *,int *,int64_t);
int sdk_net_sockname(int64_t,int,void *,int *);
int sdk_net_shutdown(int64_t,int);
int sdk_net_setsockopt(int64_t,int,int,const void *,int);
int sdk_net_getsockopt(int64_t,int,int,void *,int *);
int sdk_net_nonblocking(int64_t,int);
int sdk_net_resolve(const char *,uint8_t *,int);
void *sdk_thread_spawn(void (*)(void *),void *,size_t,const char *);
int sdk_thread_join(void *);
void sdk_thread_detach(void *);
int sdk_thread_poll(int *);
int sdk_thread_exit(int);
void sdk_thread_yield(void);
uintptr_t sdk_task_id(void);
int sdk_clib_lock(void);
void sdk_clib_unlock(int);
int sdk_futex_wait(volatile uint32_t *,uint32_t,int64_t);
int sdk_futex_wake(volatile uint32_t *,int);
long sdk_tls_alloc(void);
void sdk_tls_free(long);
int sdk_tls_set(long,uintptr_t);
uintptr_t sdk_tls_get(long);
uint64_t sdk_claim_context(void);
uintptr_t sdk_do_method_a(void *,void *);
uintptr_t sdk_do_super_method_a(void *,void *,void *);
uintptr_t sdk_coerce_method_a(void *,void *,void *);
size_t sdk_arg_count(uint64_t);
int sdk_from_workbench(void);
const uint8_t *sdk_arg(uint64_t,size_t,size_t *);
void *sdk_alloc(size_t,size_t);
void sdk_dealloc(void *,size_t,size_t);
void sdk_diagnostic(const uint8_t *,size_t,uint64_t);
_Noreturn void sdk_fatal(uint64_t);
SdkStats sdk_stats(void);
uint64_t sdk_library_open(uint64_t,const uint8_t *,uint16_t,SdkError *);
void *sdk_library_base(uint64_t,uint64_t);
int sdk_library_close(uint64_t,uint64_t,SdkError *);
uint64_t sdk_file_open(uint64_t,const uint8_t *,int32_t,SdkError *);
int sdk_file_close(uint64_t,uint64_t,SdkError *);
int64_t sdk_file_io(uint64_t,uint64_t,uint8_t *,size_t,int32_t,SdkError *);
uint64_t sdk_stdin(uint64_t);
int sdk_stdin_interactive(uint64_t);
uint64_t sdk_stdout(uint64_t);
uint64_t sdk_stderr(uint64_t);
uint64_t sdk_signal_new(uint64_t,SdkError *);
int sdk_signal_drop(uint64_t,uint64_t,SdkError *);
int sdk_signal_post(uint64_t,uint64_t,SdkError *);
int sdk_signal_wait(uint64_t,uint64_t,SdkError *);
int sdk_signal_wait_mask(uint64_t,uint32_t,uint32_t *,SdkError *);
uint64_t sdk_port_new(uint64_t,SdkError *);
int sdk_port_drop(uint64_t,uint64_t,SdkError *);
uint64_t sdk_message_new(uint64_t,const uint8_t *,size_t,SdkError *);
int sdk_message_drop(uint64_t,uint64_t,SdkError *);
int sdk_message_copy(uint64_t,uint64_t,uint8_t *,size_t,SdkError *);
int sdk_port_put(uint64_t,uint64_t,uint64_t,uint64_t,SdkError *);
int sdk_port_receive(uint64_t,uint64_t,uint64_t,SdkError *);
int sdk_message_reply(uint64_t,uint64_t,SdkError *);
uint64_t sdk_device_open(uint64_t,const uint8_t *,uint32_t,uint32_t,SdkError *);
int sdk_device_close(uint64_t,uint64_t,SdkError *);
uint32_t sdk_device_signal_mask(uint64_t,uint64_t);
void *sdk_device_base(uint64_t,uint64_t);
size_t sdk_timer_layout(uint64_t *,size_t);
uint64_t sdk_io_new(uint64_t,uint64_t,int32_t,size_t,SdkError *);
int sdk_io_drop(uint64_t,uint64_t,SdkError *);
int sdk_io_prepare(uint64_t,uint64_t,uint32_t,uint32_t,size_t,uint32_t,SdkError *);
int sdk_io_write(uint64_t,uint64_t,const uint8_t *,size_t,SdkError *);
int64_t sdk_io_read(uint64_t,uint64_t,uint8_t *,size_t,SdkError *);
int sdk_io_set_time(uint64_t,uint64_t,uint32_t,uint32_t,SdkError *);
int sdk_io_time(uint64_t,uint64_t,uint32_t *,uint32_t *,SdkError *);
int sdk_io_result(uint64_t,uint64_t,int32_t *,uint32_t *,SdkError *);
int sdk_io_clip_id(uint64_t,uint64_t,int32_t *,SdkError *);
typedef struct { uint32_t buffer,baud,break_time;uint8_t data_bits,stop_bits,flags,pad; } SdkSerial;
int sdk_io_serial_set(uint64_t,uint64_t,const SdkSerial *,SdkError *);
int sdk_io_serial_status(uint64_t,uint64_t,uint32_t *,SdkError *);
int sdk_io_do(uint64_t,uint64_t,int32_t *,SdkError *);
int sdk_io_send(uint64_t,uint64_t,SdkError *);
int sdk_io_check(uint64_t,uint64_t,SdkError *);
int sdk_io_wait(uint64_t,uint64_t,int32_t *,SdkError *);
int sdk_io_abort(uint64_t,uint64_t,SdkError *);
uint64_t sdk_dir_open(uint64_t,const uint8_t *,SdkError *);
int sdk_dir_next(uint64_t,uint64_t,SdkEntry *,SdkError *);
int sdk_dir_close(uint64_t,uint64_t,SdkError *);
int sdk_pattern_parse(uint64_t,const uint8_t *,uint8_t *,size_t,SdkError *);
int sdk_pattern_match(uint64_t,const uint8_t *,const uint8_t *,SdkError *);
uint64_t sdk_match_open(uint64_t,const uint8_t *,SdkError *);
int sdk_match_next(uint64_t,uint64_t,SdkEntry *,uint8_t *,size_t,SdkError *);
int sdk_match_enter(uint64_t,uint64_t,SdkError *);
int sdk_match_close(uint64_t,uint64_t,SdkError *);
int sdk_entry_info(uint64_t,const uint8_t *,SdkEntry *,SdkError *);
int sdk_make_dir(uint64_t,const uint8_t *,SdkError *);
int sdk_delete(uint64_t,const uint8_t *,SdkError *);
int sdk_rename(uint64_t,const uint8_t *,const uint8_t *,SdkError *);
int sdk_set_protection(uint64_t,const uint8_t *,uint32_t,SdkError *);
int sdk_set_comment(uint64_t,const uint8_t *,const uint8_t *,SdkError *);
int sdk_set_modified(uint64_t,const uint8_t *,int32_t,int32_t,int32_t,SdkError *);
int sdk_volume_info(uint64_t,const uint8_t *,SdkVolume *,SdkError *);
int sdk_volume_flush(uint64_t,const uint8_t *,SdkError *);
uint64_t sdk_watch_new(uint64_t,const uint8_t *,uint32_t *,SdkError *);
int sdk_watch_changed(uint64_t,uint64_t,SdkError *);
int sdk_watch_end(uint64_t,uint64_t,SdkError *);
#define SDK_PROGRAM_ARGUMENTS_MAX 32768
int sdk_program_run(uint64_t,const uint8_t *,const uint8_t *,size_t,const uint8_t *,const uint8_t *,const uint8_t *,int32_t *,SdkError *);
int sdk_restart(uint64_t,SdkError *);
#define SDK_ASSIGN_SET 0
#define SDK_ASSIGN_LATE 1
#define SDK_ASSIGN_PATH 2
#define SDK_ASSIGN_ADD 3
#define SDK_ASSIGN_REMOVE 4
#define SDK_ASSIGN_REMOVE_ONE 5
typedef struct { int32_t kind;uint32_t name_length;uint8_t name[256]; } SdkAssign;
int sdk_assign_change(uint64_t,int32_t,const uint8_t *,const uint8_t *,SdkError *);
int sdk_assign_at(uint64_t,size_t,SdkAssign *,SdkError *);
int64_t sdk_assign_target(uint64_t,const uint8_t *,size_t,uint8_t *,size_t,SdkError *);
int64_t sdk_cwd_get(uint64_t,uint8_t *,size_t,SdkError *);
int sdk_cwd_set(uint64_t,const uint8_t *,SdkError *);
int64_t sdk_var_get(uint64_t,const uint8_t *,uint8_t *,size_t,int32_t,SdkError *);
int sdk_var_set(uint64_t,const uint8_t *,const uint8_t *,size_t,int32_t,SdkError *);
int sdk_var_delete(uint64_t,const uint8_t *,int32_t,SdkError *);
int sdk_file_seek(uint64_t,uint64_t,int32_t,int64_t,uint64_t *,SdkError *);
int sdk_file_position(uint64_t,uint64_t,uint64_t *,SdkError *);
int sdk_file_size(uint64_t,uint64_t,uint64_t *,SdkError *);
uint64_t sdk_gfx_rastport_new(uint64_t,SdkError *);
void *sdk_gfx_rastport_ptr(uint64_t,uint64_t);
int sdk_gfx_rastport_set_bitmap(uint64_t,uint64_t,void *,SdkError *);
int sdk_gfx_area_prepare(uint64_t,uint64_t,int32_t,int32_t,int32_t,SdkError *);
void *sdk_gfx_area_ptr(uint64_t,uint64_t,int32_t);
size_t sdk_gfx_area_size(uint64_t,uint64_t,int32_t);
int sdk_gfx_area_attach(uint64_t,uint64_t,SdkError *);
int sdk_gfx_rastport_drop(uint64_t,uint64_t,SdkError *);
uint64_t sdk_gfx_bitmap_register(uint64_t,void *,void *,SdkError *);
int sdk_gfx_bitmap_release(uint64_t,uint64_t,SdkError *);
void *sdk_gfx_rastport_bitmap(const void *);
void *sdk_gfx_rastport_font(const void *);
uint32_t sdk_gfx_rastport_style(const void *);
typedef struct { const char *name;uint32_t height,width,baseline;uint8_t style,flags,first,last; } SdkFontInfo;
int sdk_gfx_font_info(const void *,SdkFontInfo *);
#define SDK_OBJECT_FONT 0
#define SDK_OBJECT_DATATYPE 1
uint64_t sdk_object_register(uint64_t,int32_t,void *,void *,SdkError *);
int sdk_object_release(uint64_t,uint64_t,SdkError *);
size_t sdk_object_count(void);
uint64_t sdk_midi_new(uint64_t,void *,const uint8_t *,size_t,uint32_t,uint32_t,SdkError *);
int sdk_midi_link(uint64_t,uint64_t,int32_t,const uint8_t *,size_t,SdkError *);
uint32_t sdk_midi_mask(uint64_t,uint64_t);
int sdk_midi_next(uint64_t,uint64_t,uint32_t *,SdkError *);
int sdk_midi_send(uint64_t,uint64_t,uint32_t,SdkError *);
int sdk_midi_sysex_send(uint64_t,uint64_t,const uint8_t *,size_t,SdkError *);
int64_t sdk_midi_sysex_read(uint64_t,uint64_t,uint8_t *,size_t,SdkError *);
int sdk_midi_drop(uint64_t,uint64_t,SdkError *);
int64_t sdk_midi_cluster(uint64_t,void *,size_t,uint8_t *,size_t);
#define SDK_REXX_NAME_MAX 63
#define SDK_REXX_STRING_MAX 65535
#define SDK_REXX_ARGUMENTS 16
#define SDK_REXX_PROGRAM_TEXT 1U
typedef struct { uint32_t function,wants_result,count,reserved;const uint8_t *arguments[SDK_REXX_ARGUMENTS];size_t lengths[SDK_REXX_ARGUMENTS]; } SdkRexxCommand;
typedef struct { int32_t code,reserved;int64_t secondary;const uint8_t *result;size_t length; } SdkRexxAnswer;
uint64_t sdk_rexx_host_new(uint64_t,void *,const uint8_t *,size_t,SdkError *);
uint32_t sdk_rexx_host_mask(uint64_t,uint64_t);
int sdk_rexx_host_next(uint64_t,uint64_t,SdkRexxCommand *,SdkError *);
int sdk_rexx_host_reply(uint64_t,uint64_t,int32_t,int64_t,const uint8_t *,size_t,SdkError *);
int sdk_rexx_host_drop(uint64_t,uint64_t,SdkError *);
uint64_t sdk_rexx_call_start(uint64_t,void *,const uint8_t *,const uint8_t *,size_t,const uint8_t *,size_t,uint32_t,SdkError *);
uint32_t sdk_rexx_call_mask(uint64_t,uint64_t);
int sdk_rexx_call_poll(uint64_t,uint64_t,SdkRexxAnswer *,SdkError *);
int sdk_rexx_call_drop(uint64_t,uint64_t,SdkError *);
#define SDK_CX_SHOW_HIDE 1U
uint64_t sdk_cx_broker_new(uint64_t,void *,const uint8_t *,const uint8_t *,const uint8_t *,int32_t,uint32_t,int32_t *,SdkError *);
uint32_t sdk_cx_broker_mask(uint64_t,uint64_t);
int sdk_cx_broker_activate(uint64_t,uint64_t,int32_t,SdkError *);
void *sdk_cx_hotkey_new(uint64_t,uint64_t,const uint8_t *,int32_t,int32_t,SdkError *);
int sdk_cx_hotkey_drop(uint64_t,uint64_t,void *,SdkError *);
int sdk_cx_broker_next(uint64_t,uint64_t,uint32_t *,int32_t *,SdkError *);
int sdk_cx_post_key(uint64_t,uint64_t,const uint8_t *,SdkError *);
int32_t sdk_cx_command(uint64_t,void *,const uint8_t *,uint32_t,SdkError *);
int sdk_cx_broker_drop(uint64_t,uint64_t,SdkError *);
typedef struct { uint32_t type,frequency;int32_t volume,position; } SdkAudioFormat;
uint64_t sdk_audio_open(uint64_t,uint32_t,size_t,SdkError *);
uint32_t sdk_audio_mask(uint64_t,uint64_t);
int sdk_audio_write(uint64_t,uint64_t,const void *,size_t,const SdkAudioFormat *,SdkError *);
int sdk_audio_pending(uint64_t,uint64_t,int32_t *,SdkError *);
int sdk_audio_stop(uint64_t,uint64_t,SdkError *);
int sdk_audio_close(uint64_t,uint64_t,SdkError *);
uint64_t sdk_capture_open(uint64_t,uint32_t,uint32_t,uint32_t,size_t,SdkError *);
uint32_t sdk_capture_mask(uint64_t,uint64_t);
int64_t sdk_capture_read(uint64_t,uint64_t,void *,size_t,int32_t *,SdkError *);
uint64_t sdk_capture_lost(uint64_t,uint64_t);
int sdk_capture_clear(uint64_t,uint64_t,SdkError *);
int sdk_capture_close(uint64_t,uint64_t,SdkError *);
uint64_t sdk_intui_title_new(uint64_t,const uint8_t *,size_t,SdkError *);
const char *sdk_intui_title_ptr(uint64_t,uint64_t);
int sdk_intui_window_set_title(uint64_t,uint64_t,const uint8_t *,size_t,SdkError *);
int sdk_intui_window_attach(uint64_t,uint64_t,void *,void *,SdkError *);
int sdk_intui_window_cancel(uint64_t,uint64_t,SdkError *);
int sdk_intui_window_close(uint64_t,uint64_t,SdkError *);
int sdk_intui_window_info(uint64_t,uint64_t,SdkWindowInfo *,SdkError *);
int sdk_intui_next_event(uint64_t,uint64_t,SdkIntuiEvent *,SdkError *);
uint64_t sdk_intui_screen_register(uint64_t,void *,void *,SdkError *);
int sdk_intui_screen_size(uint64_t,uint64_t,int32_t *,int32_t *,SdkError *);
int sdk_intui_screen_release(uint64_t,uint64_t,SdkError *);
size_t sdk_intui_layout(uint64_t *,size_t);
int sdk_intui_window_menus(uint64_t,uint64_t,void *,const SdkMenuLine *,size_t,SdkError *);
int sdk_intui_menu_change(uint64_t,uint64_t,uint32_t,int,int,SdkError *);
int sdk_intui_window_gadgets(uint64_t,uint64_t,void *,const SdkGadget *,size_t,SdkError *);
int sdk_intui_gadget_value(uint64_t,uint64_t,uint32_t,int32_t *,SdkError *);
int sdk_intui_gadget_text(uint64_t,uint64_t,uint32_t,uint8_t *,size_t,size_t *,SdkError *);
int sdk_intui_gadget_set(uint64_t,uint64_t,uint32_t,int32_t,const SdkGadget *,SdkError *);
int sdk_intui_window_pointer(uint64_t,uint64_t,int,const uint8_t *,int32_t,int32_t,int32_t,int32_t,SdkError *);
uint64_t sdk_intui_own_screen_open(uint64_t,void *,const SdkScreen *,void **,SdkError *);
int sdk_intui_own_screen_close(uint64_t,uint64_t,SdkError *);
int sdk_intui_own_screen_info(uint64_t,uint64_t,SdkScreenInfo *,SdkError *);
int sdk_intui_screen_info(uint64_t,uint64_t,SdkScreenInfo *,SdkError *);
int sdk_intui_window_clip(uint64_t,uint64_t,void *,void *,const int16_t *,size_t,SdkError *);
void *sdk_intui_window_screen(const void *);
void *sdk_intui_screen_bitmap(const void *);
int sdk_intui_screen_buffers(uint64_t,uint64_t,void *,SdkError *);
void *sdk_intui_screen_back(uint64_t,uint64_t);
int sdk_intui_screen_swap(uint64_t,uint64_t,SdkError *);
typedef struct { uint32_t id; int32_t width, height, depth; uint8_t name[36]; } SdkDisplayMode;
uint64_t sdk_gfx_pen_obtain(uint64_t,void *,void *,uint32_t,int,uint32_t *,SdkError *);
int sdk_gfx_pen_release(uint64_t,uint64_t,SdkError *);
int sdk_gfx_pen_color(uint64_t,uint64_t,uint32_t,SdkError *);
int sdk_gfx_color(uint64_t,void *,const void *,uint32_t,uint32_t *,SdkError *);
int sdk_gfx_mode_next(uint64_t,void *,uint32_t,SdkDisplayMode *,SdkError *);
uint32_t sdk_gfx_mode_best(void *,uint32_t,uint32_t,uint32_t);
uint64_t sdk_asl_register(uint64_t,void *,void *,SdkError *);
int sdk_asl_release(uint64_t,uint64_t,SdkError *);
int sdk_asl_count(uint64_t,uint64_t,int32_t *,SdkError *);
int sdk_asl_path(uint64_t,uint64_t,int32_t,uint8_t *,size_t,size_t *,SdkError *);
size_t sdk_asl_layout(uint64_t *,size_t);
uint64_t sdk_locale_register(uint64_t,int32_t,void *,void *,SdkError *);
int sdk_locale_release(uint64_t,uint64_t,SdkError *);
int sdk_locale_info(uint64_t,uint64_t,SdkLocaleInfo *,SdkError *);
size_t sdk_locale_layout(uint64_t *,size_t);
uint64_t sdk_icon_register(uint64_t,void *,void *,SdkError *);
int sdk_icon_info(uint64_t,uint64_t,SdkIconInfo *,SdkError *);
int sdk_icon_set_default_tool(uint64_t,uint64_t,const uint8_t *,size_t,SdkError *);
int sdk_icon_set_tool_types(uint64_t,uint64_t,const uint8_t *const *,const size_t *,size_t,SdkError *);
int sdk_icon_set_stack(uint64_t,uint64_t,int32_t,SdkError *);
int sdk_icon_release(uint64_t,uint64_t,SdkError *);
uint64_t sdk_wb_port_new(uint64_t,SdkError *);
void *sdk_wb_port_ptr(uint64_t,uint64_t);
uint32_t sdk_wb_port_mask(uint64_t,uint64_t);
int sdk_wb_port_pending(uint64_t,uint64_t);
int sdk_wb_port_next(uint64_t,uint64_t,SdkAppMessage *,SdkError *);
int sdk_wb_path(uint64_t,uint64_t,int32_t,uint8_t *,size_t,size_t *,SdkError *);
int sdk_wb_port_drop(uint64_t,uint64_t,SdkError *);
uint64_t sdk_wb_object_new(uint64_t,int32_t,uint64_t,const uint8_t *,size_t,SdkError *);
const char *sdk_wb_object_text(uint64_t,uint64_t);
int sdk_wb_object_attach(uint64_t,uint64_t,void *,void *,SdkError *);
int sdk_wb_object_cancel(uint64_t,uint64_t,SdkError *);
int sdk_wb_object_remove(uint64_t,uint64_t,SdkError *);
size_t sdk_wb_layout(uint64_t *,size_t);
int sdk_callback(uint64_t,uint64_t (*)(void *,uint64_t),void *,uint64_t,uint64_t *,SdkError *);
/* Independent C oracle: count then values; no raw Rust structs enter OS calls. */
size_t sdk_layout(uint64_t *,size_t);
uint64_t sdk_scalar(int32_t,uint32_t,uintptr_t,uint64_t,size_t);
#endif
