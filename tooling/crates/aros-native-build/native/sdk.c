/* Native bridge for the bounded M1 SDK. AROS contracts: see THIRD_PARTY_NOTICES.md. */
#include "sdk.h"
#include <exec/execbase.h>
#include <exec/memory.h>
#include <exec/ports.h>
#include <exec/tasks.h>
#include <exec/io.h>
#include <exec/interrupts.h>
#include <devices/timer.h>
#include <dos/var.h>
#include <graphics/gfx.h>
#include <graphics/rastport.h>
#include <intuition/intuition.h>
#include <intuition/screens.h>
#include <dos/dosextens.h>
#include <dos/notify.h>
#include <intuition/classes.h>
#include <intuition/gadgetclass.h>
#include <libraries/gadtools.h>
#include <rexx/storage.h>
#include <libraries/commodities.h>
#include <devices/inputevent.h>
#include <proto/exec.h>
#include <proto/dos.h>
#ifndef AMI_RUST_ABI11
#include <dos/dos64.h>
#include <proto/dos64.h>
#endif
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>
#include "compatibility-gates.h"
#include "test-controls.h"
#ifdef AMI_SDK_TESTING
#include "test-file-controls.h"
#endif
#include "test-probe.h"

#define KIND_FILE 1UL
#define KIND_LIBRARY 2UL
#define KIND_SIGNAL 3UL
#define KIND_PORT 4UL
#define KIND_MESSAGE 5UL
#define KIND_DEVICE 6UL
#define KIND_REQUEST 7UL
#define KIND_DIRECTORY 8UL
#define KIND_RASTPORT 9UL
#define KIND_BITMAP 10UL
#define KIND_WINDOW 11UL
#define KIND_SCREEN 12UL
#define SDK_TITLE_MAX 127
#define KIND_ASL 13UL
#define KIND_LOCALE 14UL
#define KIND_ICON 15UL
#define KIND_WBPORT 16UL
#define KIND_WBOBJ 17UL
#define KIND_OBJECT 18UL
#define KIND_REXX_HOST 19UL
#define KIND_REXX_CALL 20UL
#define KIND_BROKER 21UL
#define KIND_AUDIO 22UL
#define KIND_WATCH 23UL
#define KIND_MATCH 24UL
#define KIND_OWN_SCREEN 25UL
#define KIND_PEN 26UL
#define KIND_MIDI 27UL
#define KIND_CAPTURE 28UL
#define WB_MAX_ARGS 8
#define WB_PATH_MAX 256
#define WB_TEXT_LIMIT 512
#define WB_TEXT_MAX 127
#define GFX_MAX_AREA_VECTORS 1024
#define IO_KIND_STANDARD 0
#define IO_KIND_TIMER 1
#define IO_KIND_CLIP 2
#define IO_KIND_SERIAL 3
#define IO_IDLE 0
#define IO_PENDING 1
#define IO_MAX_DATA 65536
#define OUTPUT_TOKEN UINT64_C(0xff00000000000001)
#define ERROR_OUTPUT_TOKEN UINT64_C(0xff00000000000002)
#define INPUT_TOKEN UINT64_C(0xff00000000000003)
struct Block { struct Block *next,*prev;void *user;size_t size,align,total,charge; };
/* Every registry record starts with its token so lookups can validate it. */
struct FileSlot { uint64_t token;BPTR handle; };
struct LibSlot { uint64_t token;struct Library *handle; };
struct SignalSlot { uint64_t token;int bit,port_owned; };
struct PortSlot { uint64_t token;struct MsgPort *handle;int signal_slot; };
struct MessageSlot { uint64_t token;struct Message native;uint8_t payload[256];size_t size;uint64_t queued_port,reply_port;int queued,state; };
/* Records are allocated one by one and never move, so a queued native
   message keeps its address while the table that indexes it grows. */
struct Registry { void **items;size_t capacity,count; };
/* A device owns its reply port; every request of the device replies there.
   Requests own their IORequest and data copy, so no Rust pointer is ever
   reachable by the device and the layout of timerequest stays in this file. */
struct DeviceSlot { uint64_t token;struct IORequest *open;size_t size,requests;uint64_t port; };
/* A RastPort the bridge allocates, so the Rust side never needs its layout,
   together with the buffers area fills need (set up on first use). */
struct RastSlot { uint64_t token;struct RastPort *rp;struct AreaInfo *area;void *vectors;struct TmpRas *tmpras;void *raster;size_t vectors_size,raster_size;int attached; };
/* A graphics.library bitmap allocated through a raw vector call; the bridge
   remembers the library base so it can free the bitmap if the program does not. */
struct BitmapSlot { uint64_t token;void *base;void *bitmap; };
/* An Intuition window. The slot owns the title text, which Intuition keeps a
   pointer to, so the window can be opened with a stable string before it
   exists (window is NULL until attached). */
struct WindowClip { void *graphics,*layers,*region; };
struct WindowSlot { uint64_t token;void *base;struct Window *window;char title[SDK_TITLE_MAX+1];uint32_t asked;uint16_t menu_next;struct WindowMenus *menus;struct WindowGadgets *gadgets;void *pointer;struct WindowClip clip; };
/* An asl.library requester allocated through a raw vector call; freed at exit
   if the program does not. */
struct AslSlot { uint64_t token;void *base;void *request; };
/* A locale.library locale (kind 0) or catalog (kind 1), closed at exit if the
   program does not. */
struct LocaleSlot { uint64_t token;int kind;void *base;void *object; };
/* An object of a library that one call with the object as its only argument
   gives back; the kind selects the call. */
struct ObjectSlot { uint64_t token;int kind;void *base;void *object; };
struct WatchSlot { uint64_t token;int signal_slot;struct NotifyRequest request;char name[128]; };
/* A public ARexx port with the message the program is working on. */
struct RexxHostSlot { uint64_t token;void *base;struct MsgPort *port;struct RexxMsg *current;char name[SDK_REXX_NAME_MAX+1]; };
/* A message sent to an ARexx host, with the port for its reply. */
struct RexxCallSlot { uint64_t token;void *base;struct MsgPort *port;struct RexxMsg *message;int done; };
/* A broker of commodities.library with the port for its messages. */
struct BrokerSlot { uint64_t token;void *base;struct MsgPort *port;CxObj *broker; };
/* A sound stream on a unit of ahi.device. The parts are used in turn; each is
   linked to the one before it, so the device plays them without a gap. There
   are two: the device only looks one linked request ahead and never plays a
   third one. */
#define AUDIO_PARTS 2
struct AmiAhiRequest;
struct AudioPart { struct AmiAhiRequest *request;uint8_t *buffer;int busy; };
struct AudioSlot { uint64_t token;struct MsgPort *port;struct AmiAhiRequest *open;size_t bytes,next;int32_t error;struct AudioPart parts[AUDIO_PARTS]; };
/* A disk object from icon.library. The bridge can replace its default tool and
   tool types with copies it owns; it puts the originals back before the
   library frees the object. */
struct IconSlot { uint64_t token;void *base;struct AmiDiskObject *object;char *orig_default;char **orig_types;void *own_default;size_t own_default_size;void *own_types;size_t own_types_size; };
/* The message port Workbench sends application messages to, with the last
   message decoded (the message itself is replied to at once). */
struct WbPortSlot { uint64_t token;struct MsgPort *port;int paths;size_t path_length[WB_MAX_ARGS];char path[WB_MAX_ARGS][WB_PATH_MAX]; };
/* An application window, icon or menu item registered with Workbench (kind 0,
   1, 2). The slot owns the text Workbench keeps a pointer to; handle is NULL
   until the registration is attached. */
struct WbObjectSlot { uint64_t token;int kind;void *base;void *handle;struct MsgPort *port;char text[WB_TEXT_MAX+1]; };
/* A locked public screen, unlocked at exit if the program forgets it. */
struct ScreenSlot { uint64_t token;void *base;void *screen; };
/* A screen of this program. Intuition keeps pointers to both texts. */
struct OwnScreenSlot { uint64_t token;void *base;struct Screen *screen;char title[SDK_TITLE_MAX+1];char name[64];struct ScreenBuffers *buffers; };
/* A pen of the palette of a screen. */
struct PenSlot { uint64_t token;void *graphics;struct Screen *screen;uint32_t pen;int own; };
struct DirSlot { uint64_t token;BPTR lock;void *fib;int wide; };
/* A search with MatchFirst() and MatchNext(); the full name follows the record of DOS. */
struct MatchSlot { uint64_t token;struct AnchorPath *anchor;int started;char pattern[128]; };
struct IoSlot { uint64_t token,device;struct IORequest *request;size_t size;uint8_t *buffer;size_t capacity;int kind,state; };
#define SLOT_BITS 20U
#define SLOT_LIMIT ((UINT64_C(1)<<SLOT_BITS)-1)
#define SEQUENCE_LIMIT ((UINT64_C(1)<<36)-1)
#define SIGNAL_SLOTS 32
static struct Registry files,libraries,ports,messages,devices,requests,directories,rastports,bitmaps,windows,pubscreens,aslrequests,localeobjs,iconobjs,wbports,wbobjects,objects,rexxhosts,rexxcalls,brokers,audios,watches,matches,ownscreens,pens,midis,captures;
static size_t object_count;
static BPTR cwd_original,cwd_owned;
static struct SignalSlot signals[SIGNAL_SLOTS];
static APTR registry_pool;
static uint64_t slot_limit=SLOT_LIMIT;
static struct Block *blocks;
static struct Task *owner;
static struct Library *mandatory_dos;
static int active,closing,callback_active,claimed,initialized,fatal_started;
static jmp_buf cleanup_resume;
static int cleanup_resume_ready,cleanup_error;
static int argument_count;
static char **arguments;
static uint64_t sequence,context_key;
static SdkStats stats;

uintptr_t sdk_do_method_a(void *object,void *message) {
 if(!object || !message)return 0;
 return (uintptr_t)CALLHOOKPKT((struct Hook *)OCLASS((Object *)object),object,message);
}
uintptr_t sdk_do_super_method_a(void *class_pointer,void *object,void *message) {
 Class *class=(Class *)class_pointer;
 if(!class || !class->cl_Super || !object || !message)return 0;
 return (uintptr_t)CALLHOOKPKT((struct Hook *)class->cl_Super,object,message);
}
uintptr_t sdk_coerce_method_a(void *class_pointer,void *object,void *message) {
 if(!class_pointer || !object || !message)return 0;
 return (uintptr_t)CALLHOOKPKT((struct Hook *)class_pointer,object,message);
}
/* Default production observer: independent debugger can observe depth directly. */
volatile uint64_t ami_sdk_diagnostic_depth;
static uint64_t next_token(unsigned kind,size_t slot) {
 if (test_hit(9)) return 0;
 if (sequence >= SEQUENCE_LIMIT) return 0;
 return ((uint64_t)kind<<56)|((++sequence)<<SLOT_BITS)|(slot+1);
}
static int refuse(SdkError *e,int kind,int64_t native) {if(e){e->kind=kind;e->native=native;}++stats.refusals;return -1;}
static int clear_error(SdkError *e) {if(e){e->kind=0;e->native=0;}return 0;}
#ifdef AMI_RUST_ABI11
__attribute__((noinline))
#endif
static struct Task *current_task(void) {return FindTask(NULL);}
static int owner_is_current(void) {return owner && current_task()==owner;}
/* Sets the window pointer of the calling process and returns the previous one. With (APTR)-1 DOS
   fails a call on a volume that is not there instead of opening a "Please insert volume X"
   requester and waiting for a person. A task that is not a DOS process has no window pointer, so
   it is left alone and the argument is returned. Used by std around its path calls. */
void *sdk_proc_window_set(void *window) {
 struct Process *me=(struct Process *)current_task();
 if(!me || me->pr_Task.tc_Node.ln_Type!=NT_PROCESS)return window;
 APTR previous=me->pr_WindowPtr;me->pr_WindowPtr=window;return previous;
}
/* Writes the full name of the object at path to buf (size bytes), as DOS gives it: assigns and the
   current directory resolved, the volume by its name ("RAM Disk:T" for "T:"). An empty path is the
   current directory. Returns 0, or the DOS error code; ERROR_LINE_TOO_LONG when buf is too small, and
   ERROR_OBJECT_IN_USE for a file that is locked exclusively (open for writing). Used by std's
   canonicalize, because realpath() of the C library fails for every path. */
long sdk_path_name(const char *path,char *buf,size_t size) {
 if(!path || !buf || size==0 || size>0x7fffffff)return ERROR_BAD_NUMBER;
 BPTR lock=Lock((CONST_STRPTR)path,SHARED_LOCK);
 if(!lock){SIPTR error=IoErr();return error?error:ERROR_OBJECT_NOT_FOUND;}
 BOOL named=NameFromLock(lock,(STRPTR)buf,(LONG)size);SIPTR error=named?0:IoErr();
 UnLock(lock);
 return named?0:(error?error:ERROR_LINE_TOO_LONG);
}
/* The same for an open file, whatever it is called by now. A handler that does not know the packet gives
   an error. */
int __get_default_file(int fd,long *handle);
long sdk_fd_name(int fd,char *buf,size_t size) {
 long handle=0;
 if(!buf || size==0 || size>0x7fffffff || __get_default_file(fd,&handle)!=0 || !handle)return ERROR_BAD_NUMBER;
 if(NameFromFH((BPTR)handle,(STRPTR)buf,(LONG)size))return 0;
 SIPTR error=IoErr();
 return error?error:ERROR_LINE_TOO_LONG;
}
/* Whether the object at path is a soft link itself; links in the directories before it are followed. Lock()
   follows a link, so the handler is asked about the name in its directory. The answer is checked, because
   CDVDFS gives a target ("illegal_link") for every file: the path and the target must be the same object, or
   the path must lead nowhere. Used by std where lstat() of the C library follows links
   (ABI-v11). */
int sdk_path_is_softlink(const char *path) {
 char target[1024];LONG got=-1;int link=0;
 const char *name=(const char *)FilePart((CONST_STRPTR)path);size_t before=(size_t)(name-path);
 if(!*name)return 0;
 char *parent=(char *)AllocVec(before+1,MEMF_ANY);if(!parent)return 0;
 CopyMem((APTR)path,parent,before);parent[before]=0;
 /* "a/" is a directory as "a" is, but "/" and "a//" name a parent */
 if(before>1 && parent[before-1]=='/' && parent[before-2]!='/' && parent[before-2]!=':')parent[before-1]=0;
 BPTR dir=Lock((CONST_STRPTR)parent,SHARED_LOCK);
 if(dir)got=ReadLink(((struct FileLock *)BADDR(dir))->fl_Task,dir,(CONST_STRPTR)name,(STRPTR)target,sizeof(target)-1);
 FreeVec(parent);
 if(got>0 && got<(LONG)sizeof(target)){
  target[got]=0;
  BPTR object=Lock((CONST_STRPTR)path,SHARED_LOCK);
  if(object){
   BPTR here=CurrentDir(dir),end=Lock((CONST_STRPTR)target,SHARED_LOCK);CurrentDir(here);
   if(end){link=SameLock(object,end)==LOCK_SAME;UnLock(end);}
   UnLock(object);
  }
  else link=IoErr()!=ERROR_OBJECT_IN_USE;
 }
 if(dir)UnLock(dir);
 return link || got==-2;
}
/* Writes what the soft link at path points to, as the handler gives it. Returns 0, or a DOS error code:
   ERROR_OBJECT_WRONG_TYPE for anything but a soft link, ERROR_LINE_TOO_LONG when buf is too small. The C
   library reports any object as a link where the handler answers for any object (CDVDFS). Used by std. */
long sdk_path_read_link(const char *path,char *buf,size_t size) {
 if(!path || !buf || size<2 || size>0x7fffffff)return ERROR_BAD_NUMBER;
 BPTR there=Lock((CONST_STRPTR)path,SHARED_LOCK);SIPTR missing=there?0:IoErr();if(there)UnLock(there);
 const char *name=(const char *)FilePart((CONST_STRPTR)path);size_t before=(size_t)(name-path);
 char *parent=(char *)AllocVec(before+1,MEMF_ANY);if(!parent)return ERROR_NO_FREE_STORE;
 CopyMem((APTR)path,parent,before);parent[before]=0;
 if(before>1 && parent[before-1]=='/' && parent[before-2]!='/' && parent[before-2]!=':')parent[before-1]=0;
 BPTR dir=Lock((CONST_STRPTR)parent,SHARED_LOCK);long error=0;FreeVec(parent);
 if(!dir){SIPTR e=IoErr();return e?e:ERROR_OBJECT_NOT_FOUND;}
 if(!sdk_path_is_softlink(path))error=missing?missing:ERROR_OBJECT_WRONG_TYPE;
 else{
  LONG got=ReadLink(((struct FileLock *)BADDR(dir))->fl_Task,dir,(CONST_STRPTR)name,(STRPTR)buf,(ULONG)(size-1));
  if(got==-2 || got>=(LONG)size)error=ERROR_LINE_TOO_LONG;
  else if(got<=0){error=IoErr();if(!error)error=ERROR_OBJECT_WRONG_TYPE;}
  else buf[got]=0;
 }
 UnLock(dir);return error;
}
/* Makes path a link: a soft link to the text target, or a hard link to the file target. Returns 0, or a
   DOS error code. A handler takes the lock of a hard link for one of its own, so a target on another
   volume is refused here. Used by std. */
long sdk_path_make_link(const char *target,const char *path,int soft) {
 if(!target || !path)return ERROR_BAD_NUMBER;
 long error=0;
 if(soft){
  if(MakeLink((CONST_STRPTR)path,(SIPTR)target,TRUE))return 0;
  error=IoErr();return error?error:ERROR_ACTION_NOT_KNOWN;
 }
 BPTR lock=Lock((CONST_STRPTR)target,SHARED_LOCK);
 if(!lock){error=IoErr();return error?error:ERROR_OBJECT_NOT_FOUND;}
 struct FileInfoBlock *fib=(struct FileInfoBlock *)AllocDosObject(DOS_FIB,NULL);
 struct DevProc *to=GetDeviceProc((CONST_STRPTR)path,NULL);
 if(!fib)error=ERROR_NO_FREE_STORE;
 else if(!to){error=IoErr();if(!error)error=ERROR_OBJECT_NOT_FOUND;}
 else if(to->dvp_Port!=((struct FileLock *)BADDR(lock))->fl_Task)error=ERROR_RENAME_ACROSS_DEVICES;
 else if(!Examine(lock,fib)){error=IoErr();if(!error)error=ERROR_OBJECT_NOT_FOUND;}
 else if(fib->fib_DirEntryType>0)error=ERROR_OBJECT_WRONG_TYPE;
 else if(!MakeLink((CONST_STRPTR)path,(SIPTR)lock,FALSE)){error=IoErr();if(!error)error=ERROR_ACTION_NOT_KNOWN;}
 if(to)FreeDeviceProc(to);
 if(fib)FreeDosObject(DOS_FIB,fib);
 UnLock(lock);return error;
}

/* ---- File locks for std::fs::File::lock ----
   DOS has record locks (LockRecord), but no file system of AROS for local disks knows them: SFS, PFS3, FAT,
   AFS and the RAM disk all refuse the packet. So the locks are kept in one table for the whole system, a
   public semaphore with a list. They are advisory, as flock() is on Unix: they hold between the programs
   that ask for them, and nothing stops another program from writing.

   A file is known by its full name, without regard to case. An owner is an address that is unique in the
   single address space of the system for as long as the file is open. What a program still holds when it
   ends is given back (file_locks_end). The table stays when it is empty: another program may be about to
   use it. Its layout belongs to the name of the semaphore; change both together. */
struct file_lock {struct MinNode node;const void *owner,*program;ULONG exclusive,size;char name[];};
struct file_lock_table {struct SignalSemaphore semaphore;struct MinList locks;char name[32];};
static const char file_lock_program=0;   /* its address stands for this program */
static int file_locks_used;
static struct file_lock_table *file_lock_table(int make) {
 static const char name[]="ami-rust file locks 1";
 struct file_lock_table *fresh=make?(struct file_lock_table *)AllocMem(sizeof(*fresh),MEMF_PUBLIC|MEMF_CLEAR):NULL;
 if(fresh){
  CopyMem((APTR)name,fresh->name,sizeof(name));NEWLIST((struct List *)&fresh->locks);
  fresh->semaphore.ss_Link.ln_Name=fresh->name;
 }
 Forbid();
 struct file_lock_table *table=(struct file_lock_table *)FindSemaphore((CONST_STRPTR)name);
 if(!table && fresh){AddSemaphore(&fresh->semaphore);table=fresh;fresh=NULL;}
 Permit();
 if(fresh)FreeMem(fresh,sizeof(*fresh));
 return table;
}
static int file_lock_upper(unsigned char c) {
 return (c>='a' && c<='z') || (c>=0xe0 && c<=0xfe && c!=0xf7)?c-32:c;
}
static int file_lock_same(const char *a,const char *b) {
 while(*a && file_lock_upper((unsigned char)*a)==file_lock_upper((unsigned char)*b)){++a;++b;}
 return !*a && !*b;
}
static void file_lock_remove(struct file_lock *l) {Remove((struct Node *)&l->node);FreeMem(l,l->size);}
/* Tries to lock the file. A lock that the owner has already is replaced; when that is not possible it stays,
   or with give_up is given back, so that two owners who both wait for more do not wait for each other.
   Returns 0, 1 when another owner is in the way, or -1 when there is no memory. */
int sdk_file_lock(const char *name,const void *owner_key,int exclusive,int give_up) {
 if(!name || !owner_key)return -1;
 size_t size=sizeof(struct file_lock)+strlen(name)+1;
 struct file_lock *entry=(struct file_lock *)AllocMem(size,MEMF_PUBLIC);
 struct file_lock_table *table=file_lock_table(1);
 if(!entry || !table){if(entry)FreeMem(entry,size);return -1;}
 entry->owner=owner_key;entry->program=&file_lock_program;entry->exclusive=exclusive!=0;entry->size=(ULONG)size;
 strcpy(entry->name,name);
 int busy=0;struct file_lock *mine=NULL;
 ObtainSemaphore(&table->semaphore);
 for(struct MinNode *n=table->locks.mlh_Head;n->mln_Succ;n=n->mln_Succ){
  struct file_lock *l=(struct file_lock *)n;
  if(l->owner==owner_key)mine=l;
  else if((exclusive || l->exclusive) && file_lock_same(l->name,name))busy=1;
 }
 if(mine && (!busy || give_up))file_lock_remove(mine);
 if(!busy){AddTail((struct List *)&table->locks,(struct Node *)&entry->node);file_locks_used=1;}
 ReleaseSemaphore(&table->semaphore);
 if(busy)FreeMem(entry,size);
 return busy;
}
static void file_locks_remove(const void *owner_key) {
 struct file_lock_table *table=file_lock_table(0);if(!table)return;
 ObtainSemaphore(&table->semaphore);
 for(struct MinNode *n=table->locks.mlh_Head,*next;(next=n->mln_Succ);n=next){
  struct file_lock *l=(struct file_lock *)n;
  if(owner_key?l->owner==owner_key:l->program==&file_lock_program)file_lock_remove(l);
 }
 ReleaseSemaphore(&table->semaphore);
}
void sdk_file_unlock(const void *owner_key) {if(owner_key)file_locks_remove(owner_key);}
static void file_locks_end(void) {if(file_locks_used){file_locks_used=0;file_locks_remove(NULL);}}

/* Writes the full name of the file that this program was loaded from. A Shell keeps the name of the command
   and Workbench sends the name of the icon; both are names in the directory that DOS gives the process as
   PROGDIR:. A name there is only believed if the file exists. Returns 0, or a DOS error code;
   ERROR_OBJECT_NOT_FOUND for a resident command, which has no file. Used by std's current_exe. */
static BPTR program_directory;   /* set by sdk_begin, as the name; the directory of the main task */
static char program_name[256];
static void program_file_remember(void) {
 struct Process *me=(struct Process *)current_task();
 if(!me || me->pr_Task.tc_Node.ln_Type!=NT_PROCESS)return;
 program_directory=me->pr_HomeDir;
 if(me->pr_CLI && !GetProgramName((STRPTR)program_name,sizeof(program_name)))program_name[0]=0;
 if(!program_name[0] && me->pr_Task.tc_Node.ln_Name){
  /* Workbench names the process after the program, and so does sdk_proc_run. */
  const char *name=me->pr_Task.tc_Node.ln_Name;
  if(strlen(name)<sizeof(program_name))strcpy(program_name,name);
 }
}
long sdk_program_path(char *buf,size_t size) {
 if(!buf || size==0 || size>0x7fffffff)return ERROR_BAD_NUMBER;
 if(!program_directory || !program_name[0])return ERROR_OBJECT_NOT_FOUND;
 BPTR here=CurrentDir(program_directory);
 BPTR file=Lock(FilePart((CONST_STRPTR)program_name),SHARED_LOCK);
 long error=file?0:IoErr();
 CurrentDir(here);
 if(!file)return error?error:ERROR_OBJECT_NOT_FOUND;
 if(!NameFromLock(file,(STRPTR)buf,(LONG)size)){error=IoErr();if(!error)error=ERROR_LINE_TOO_LONG;}
 UnLock(file);return error;
}
/* Gives the object at path the date that is seconds after 1978-01-01 00:00. Returns 0, or the DOS error
   code. std keeps the date of a file that is still open itself. utimes() of newer C libraries keeps it
   too and sets it again at the close, even when the program wrote to the file after the call. */
long sdk_set_file_date(const char *path,uint32_t seconds) {
 if(!path)return ERROR_BAD_NUMBER;
 struct DateStamp ds;
 ds.ds_Days=(LONG)(seconds/86400);
 ds.ds_Minute=(LONG)(seconds/60%1440);
 ds.ds_Tick=(LONG)(seconds%60*TICKS_PER_SECOND);
 if(SetFileDate((CONST_STRPTR)path,&ds))return 0;
 SIPTR error=IoErr();
 return error?error:ERROR_OBJECT_NOT_FOUND;
}

/* ---- Child programs for std::process ----
   A child is a DOS process of its own: the program is loaded with LoadSeg and started with CreateNewProc
   (NP_Seglist, with the arguments in NP_Arguments), not through a shell. A shell would read the command
   line again: it ends a quoted word at an escaped quote (*") when it looks for a comment, so an argument
   with a quote and a later semicolon was cut, and a redirection in an argument would be run. Without a
   shell the program gets the argument string as it is.

   sdk_proc_streams stores the Input(), Output() and ErrorOutput() handles of the main task, which a child
   inherits. They are valid in every process and stay open until the program has ended, which waits for
   every child. The handles of a thread are its own (DOS gives each process new ones on NIL:) and are
   closed with it, so a child of a thread gets those of the main task too.

   sdk_proc_run loads the program, starts it and waits for it to end, in the calling task, and stores
   the return code in *rc. It returns 0, or a DOS error code when the program could not be run at all.
   program is the file name, arguments the argument string with its closing line feed. Each stream is a
   file name (NIL: is the null device; it is opened here for input, created and truncated for output) or,
   when the name is NULL, the handle that is given. When the output and the error name the same file they
   share one handle. The handles that this function opens, and only those, are closed before it returns.
   A handle that is given is used by the parent and by other children at the same time, and DOS puts the
   arguments of a program into the buffer of its input, where ReadArgs() looks for them. So the child gets
   a handle structure of its own for it, on the same open file (proc_alias), as exec() of the C library does.
   PROGDIR: of the child is the directory of its program.
   The return code comes from NP_ExitCode, which DOS calls in the child when the program has ended. The
   function returns only when the child process has gone altogether (NP_NotifyOnDeath: DOS signals
   SIGF_CHILD as the last thing the process does): the exit code is given earlier, while the process still
   holds its handles and its segments, and a caller that went on at once saw the program's own file as
   missing for about a second (ABI-v1, one run in ten). */
#include <dos/dostags.h>
struct proc_child {volatile LONG done;volatile LONG rc;};
static void proc_child_exit(IPTR result,IPTR data) {
 struct proc_child *c=(struct proc_child *)data;
 c->rc=(LONG)result;c->done=1;
}
static BPTR main_streams[3];   /* set by sdk_begin */
void sdk_proc_streams(uintptr_t *in,uintptr_t *out,uintptr_t *err) {
 *in=(uintptr_t)main_streams[0];*out=(uintptr_t)main_streams[1];*err=(uintptr_t)main_streams[2];
}
/* A second handle structure for the file that fh has open, with a buffer of its own. It is freed with
   proc_alias_free and never closed: the file belongs to fh. */
static BPTR proc_alias(BPTR fh) {
 struct FileHandle *from=(struct FileHandle *)BADDR(fh);
 struct FileHandle *to=(struct FileHandle *)AllocDosObject(DOS_FILEHANDLE,NULL);
 if(!to)return BNULL;
 to->fh_Interactive=from->fh_Interactive;to->fh_Type=from->fh_Type;
 to->fh_Func3=from->fh_Func3;to->fh_Args=from->fh_Args;to->fh_Arg2=from->fh_Arg2;
 return MKBADDR(to);
}
static void proc_alias_free(BPTR fh) {if(fh)FreeDosObject(DOS_FILEHANDLE,BADDR(fh));}
long sdk_proc_run(const char *program,const char *arguments,const char *in,const char *out,const char *err,
                  uintptr_t in_h,uintptr_t out_h,uintptr_t err_h,int32_t *rc) {
 if(!program || !arguments || !rc)return ERROR_BAD_NUMBER;
 BPTR seg=LoadSeg((CONST_STRPTR)program);
 if(!seg){SIPTR e=IoErr();return e?e:ERROR_OBJECT_NOT_FOUND;}
 BPTR ih=(BPTR)in_h,oh=(BPTR)out_h,eh=(BPTR)err_h;
 BOOL io=FALSE,oo=FALSE,eo=FALSE;
 long error=0;
 if(in){ih=Open((CONST_STRPTR)in,MODE_OLDFILE);io=ih!=BNULL;if(!ih)error=IoErr();}
 if(!error && out){oh=Open((CONST_STRPTR)out,MODE_NEWFILE);oo=oh!=BNULL;if(!oh)error=IoErr();}
 if(!error){
  if(err && out && strcmp(err,out)==0)eh=oh;
  else if(err){eh=Open((CONST_STRPTR)err,MODE_NEWFILE);eo=eh!=BNULL;if(!eh)error=IoErr();}
 }
 BPTR ia=BNULL,oa=BNULL,ea=BNULL;
 if(!error && !in && ih && !(ia=proc_alias(ih)))error=ERROR_NO_FREE_STORE;
 if(!error && !out && oh && !(oa=proc_alias(oh)))error=ERROR_NO_FREE_STORE;
 if(!error && !err && eh && eh!=oh && !(ea=proc_alias(eh)))error=ERROR_NO_FREE_STORE;
 if(!error){
  /* Output and error on one handle share one buffer too, so that their order stays. */
  BPTR ci=ia?ia:ih,co=oa?oa:oh,ce=ea?ea:(!err && eh==oh?co:eh);
  BPTR home=BNULL,file=Lock((CONST_STRPTR)program,SHARED_LOCK);
  if(file){home=ParentDir(file);UnLock(file);}
  struct proc_child child={0,0};
  struct Process *p=CreateNewProcTags(NP_Seglist,(IPTR)seg,NP_FreeSeglist,TRUE,NP_Name,(IPTR)program,
   NP_Arguments,(IPTR)arguments,NP_Input,(IPTR)ci,NP_Output,(IPTR)co,NP_Error,(IPTR)ce,
   NP_CloseInput,FALSE,NP_CloseOutput,FALSE,NP_CloseError,FALSE,NP_StackSize,131072,NP_Cli,TRUE,
   NP_NotifyOnDeath,TRUE,NP_ExitCode,(IPTR)proc_child_exit,NP_ExitData,(IPTR)&child,
   home?NP_HomeDir:TAG_IGNORE,(IPTR)home,TAG_DONE);
  if(!p){error=IoErr();if(!error)error=ERROR_NO_FREE_STORE;if(home)UnLock(home);UnLoadSeg(seg);seg=BNULL;}
  else{Wait(SIGF_CHILD);*rc=child.done?(int32_t)child.rc:20;seg=BNULL;}
  if(oa)Flush(oa);
  if(ea)Flush(ea);
 }
 proc_alias_free(ia);proc_alias_free(oa);proc_alias_free(ea);
 if(seg)UnLoadSeg(seg);
 if(io)Close(ih);
 if(oo)Close(oh);
 if(eo)Close(eh);
 return error;
}

/* ---- Threads for std ----
   A std thread is a DOS process made by sdk_thread_spawn. Its record is on thread_list from the spawn
   until the process has ended. The process starts in thread_trampoline, which calls the Rust entry
   and, when that returns or the thread is ended early (sdk_thread_exit, sdk_fatal, sdk_thread_poll),
   finishes under Forbid(): the program can only be unloaded after the last of its code has run.

   Ending the program while threads run would leave them running code that is unloaded (measured:
   a page fault on ABI-v1). So the program ends only after every thread has: exit_requested is set,
   every task of the program gets THREAD_KICK, and the threads end at their next safe point (a wait in
   sdk_futex_wait or sdk_thread_join, or a call of sdk_thread_poll). A thread that never reaches one
   keeps the program waiting. A thread that calls process::exit or panics records its code here and
   ends; the main task ends the program at its next safe point.

   A thread that ends early (thread_stop) leaves Rust frames behind that others may still use: a scoped
   thread borrows from the stack of its parent, a channel without a buffer hands a value over on the
   stack of the receiver. So it stays where it is, with its stack, until no Rust code runs any more: every
   other thread has ended or stopped too, and the main task is at the end of the program. */
#include <dos/dostags.h>
#ifndef AMI_RUST_ABI11
#include <proto/task.h>
APTR TaskResBase;
#endif
/* Every program links this file, so nothing here may raise the library versions that a program
   requires, which the rest of this file states (exec.library 36). The code uses no call that needs
   more, with one exception: the task storage of ABI-v11 (exec.library 51) is called through its
   library vectors, which state no version, after a version check at run time (task_storage_ready). */

struct sdk_thread {
 struct MinNode node;
 struct Task *task;
 void (*entry)(void *);
 void *arg;
 struct Task *joiner;
 ULONG joinmask;
 int done,refs;
 jmp_buf end;
};
struct futex_waiter {
 struct MinNode node;
 volatile uint32_t *address;
 struct Task *task;
 ULONG mask;
 volatile int woken;
};
#define THREAD_KICK SIGBREAKF_CTRL_F
static struct MinList thread_list,futex_list;
static struct Task *clib_owner;
static int clib_depth;
static struct MinList clib_waiters;
static int threads_ready;
static volatile int threads_started,threads_live,threads_stopped,exit_requested,main_waiting;
static volatile int thread_exit_code,thread_exit_code_set;

static void init_min_list(struct MinList *list) {
 list->mlh_Head = (struct MinNode *)&list->mlh_Tail;
 list->mlh_Tail = NULL;
 list->mlh_TailPred = (struct MinNode *)list;
}

/* Under Forbid(). */
static void threads_init(void) {
 if(threads_ready)return;
 init_min_list(&thread_list);
 init_min_list(&futex_list);
 init_min_list(&clib_waiters);
 threads_ready=1;
}
/* Under Forbid(). */
static struct sdk_thread *thread_self(void) {
 struct Task *me=FindTask(NULL);
 if(!threads_ready)return NULL;
 for(struct MinNode *n=thread_list.mlh_Head;n->mln_Succ;n=n->mln_Succ)
  if(((struct sdk_thread *)n)->task==me)return (struct sdk_thread *)n;
 return NULL;
}
/* Under Forbid(): wake every task of the program from its waits in this bridge. */
static void threads_kick_all(void) {
 if(owner)Signal(owner,THREAD_KICK);
 for(struct MinNode *n=thread_list.mlh_Head;n->mln_Succ;n=n->mln_Succ){
  struct sdk_thread *t=(struct sdk_thread *)n;if(t->task)Signal(t->task,THREAD_KICK);
 }
}
static void threads_request_exit(int code) {
 Forbid();
 if(!thread_exit_code_set){thread_exit_code=code;thread_exit_code_set=1;}
 exit_requested=1;threads_kick_all();
 Permit();
}
static void clib_leave(void);
/* Under Forbid(): no Rust code runs any more (see above). */
static int threads_at_rest(void) {return main_waiting && threads_stopped>=threads_live;}
/* Ends the calling thread early, when the program is ending. Does not return. */
static _Noreturn void thread_stop(struct sdk_thread *t) {
 clib_leave();
 Forbid();
 threads_stopped++;
 if(threads_at_rest())threads_kick_all();
 while(!threads_at_rest())Wait(THREAD_KICK);
 Permit();
 longjmp(t->end,1);
}
static void net_task_end(void);
static void thread_trampoline(void) {
 struct Task *me=FindTask(NULL);
 struct sdk_thread *t=(struct sdk_thread *)me->tc_UserData;
 Forbid();t->task=me;Permit();
 if(!setjmp(t->end))t->entry(t->arg);
 net_task_end();
 Forbid();
 t->done=1;
 if(t->joiner)Signal(t->joiner,t->joinmask);
 Remove((struct Node *)&t->node);
 threads_live--;
 if(threads_at_rest())threads_kick_all();
 if(main_waiting && owner)Signal(owner,THREAD_KICK);
 if(--t->refs==0)FreeVec(t);
 /* Returning ends the process; Forbid() lasts until it is gone. */
}
/* Starts entry(arg) in a new DOS process with the given stack. Returns a handle for join or detach,
   or NULL. */
void *sdk_thread_spawn(void (*entry)(void *),void *arg,size_t stack,const char *name) {
 struct sdk_thread *t=(struct sdk_thread *)AllocVec(sizeof(*t),MEMF_PUBLIC|MEMF_CLEAR);
 if(!t)return NULL;
 if(stack>0x7fffffff){FreeVec(t);return NULL;}   /* pr_StackSize is a LONG */
 t->entry=entry;t->arg=arg;t->refs=2;
 Forbid();threads_init();AddTail((struct List *)&thread_list,(struct Node *)&t->node);threads_live++;threads_started=1;Permit();
 if(stack<16384)stack=16384;
 struct TagItem tags[]={
  {NP_Entry,(IPTR)thread_trampoline},{NP_StackSize,(IPTR)stack},
  {NP_Name,(IPTR)(name && *name?name:"rust thread")},{NP_UserData,(IPTR)t},{TAG_DONE,0}};
 if(!CreateNewProc(tags)){
  Forbid();Remove((struct Node *)&t->node);threads_live--;Permit();
  FreeVec(t);return NULL;
 }
 return t;
}
/* Waits until the thread has ended and releases the handle. Returns 0, or 1 when the wait was ended
   because the program is ending; then the thread may still run and the caller must call
   sdk_thread_poll. */
int sdk_thread_join(void *handle) {
 struct sdk_thread *t=(struct sdk_thread *)handle;
 BYTE signal=AllocSignal(-1);ULONG mask=signal>=0?1UL<<signal:0;
 int interrupted=0;
 Forbid();
 t->joiner=FindTask(NULL);t->joinmask=mask;
 while(!t->done){
  if(exit_requested){interrupted=1;break;}
  if(mask)Wait(mask|THREAD_KICK);else{Permit();Delay(1);Forbid();}
 }
 t->joiner=NULL;
 if(--t->refs==0)FreeVec(t);
 Permit();
 if(signal>=0)FreeSignal(signal);
 return interrupted;
}
void sdk_thread_detach(void *handle) {
 struct sdk_thread *t=(struct sdk_thread *)handle;
 Forbid();if(--t->refs==0)FreeVec(t);Permit();
}
/* A safe point. When the program is ending, a thread ends here (it does not return), and in the main task
   the result is 1 and *code the exit code, if a thread asked for one. Otherwise 0. A task that holds the
   lock of the C library is in the middle of something, such as a rename in several steps, and goes on. */
int sdk_thread_poll(int *code) {
 if(!exit_requested || clib_owner==FindTask(NULL))return 0;
 Forbid();struct sdk_thread *t=thread_self();int set=thread_exit_code_set;*code=thread_exit_code;Permit();
 if(t)thread_stop(t);
 return set;
}
/* process::exit from a thread: records the code and ends the thread. Returns 0 in the main task
   (and in a task that std did not start), which then ends the program itself. */
int sdk_thread_exit(int code) {
 Forbid();struct sdk_thread *t=thread_self();Permit();
 if(!t)return 0;
 threads_request_exit(code);
 thread_stop(t);
}
/* Ends every thread (at its next safe point) and waits for them; the main task, at its end. */
static void threads_end_all(void) {
 if(!threads_started)return;
 clib_leave();
 Forbid();
 exit_requested=1;main_waiting=1;threads_kick_all();
 while(threads_live>0)Wait(THREAD_KICK);
 main_waiting=0;
 Permit();
 SetSignal(0,THREAD_KICK);
}
/* Exec has no yield. Measured on both ABIs with two threads taking turns:
   - SetTaskPri() to the same or a lower priority and back (what AROS's own sched_yield does): the
     other thread ran before 2 of 4000 turns;
   - Delay(0): 4000 of 4000, but a timer tick (about 10 ms) per call;
   - this: 4000 of 4000 at about 3 microseconds per call. It marks the time slice as over and a switch
     as pending, and Permit() then runs the scheduler, as AROS's pthread code does on classic AmigaOS.
     SysFlags and AttnResched are documented as private in exec/execbase.h of both SDKs. */
#ifdef __aarch64__
/* The AArch64 kernel keeps the time slice flag in private per-CPU data, so the marking below has no
   effect there: the other thread ran before 2 of 4000 turns. The scheduler does switch at once to a
   ready task of a higher priority. So the caller lowers its own priority by one for the switch, and
   its tc_Switch hook, which Exec calls before it puts the task back on the ready list, restores it:
   the caller queues behind the tasks of its own priority, as after a full time slice. */
AROS_UFH1(static void,yield_switched,AROS_UFHA(struct ExecBase *,base,A6)) {
 AROS_USERFUNC_INIT
 struct Task *me=FindTask(NULL);
 (void)base;
 me->tc_Flags&=~TF_SWITCH;
 me->tc_Node.ln_Pri++;
 AROS_USERFUNC_EXIT
}
void sdk_thread_yield(void) {
 struct Task *me=FindTask(NULL);
 Forbid();
 Disable();
 struct Node *ready=GetHead(&SysBase->TaskReady);
 int other=ready && ready->ln_Pri>=me->tc_Node.ln_Pri;
 Enable();
 if(other && me->tc_Node.ln_Pri>-128 && !(me->tc_Flags&TF_SWITCH)){
  APTR hook=me->tc_Switch;
  me->tc_Switch=(APTR)yield_switched;
  me->tc_Flags|=TF_SWITCH;
  SetTaskPri(me,me->tc_Node.ln_Pri-1);
  Reschedule();
  Permit();
  Forbid();
  if(me->tc_Flags&TF_SWITCH){me->tc_Flags&=~TF_SWITCH;SetTaskPri(me,me->tc_Node.ln_Pri+1);}
  me->tc_Switch=hook;
 }
 Permit();
}
#else
void sdk_thread_yield(void) {
 Forbid();
#ifdef ARF_AttnSwitch
 SysBase->SysFlags |= SFF_QuantumOver;
 SysBase->AttnResched |= ARF_AttnSwitch;
#else
 /* Upstream Exec records the pending switch in SysFlags. Reschedule() sets that bit; under
    Forbid() it does not switch by itself, Permit() does. The quantum bit is set atomically,
    because interrupts update the same word. Measured on an upstream ABI-v1 image: the other
    thread ran before 3954 and 3970 of 4000 turns, and before 2 without Reschedule(). */
 __atomic_fetch_or(&SysBase->SysFlags, SFF_QuantumOver, __ATOMIC_RELAXED);
 Reschedule();
#endif
 Permit();
}
#endif
uintptr_t sdk_task_id(void) {return (uintptr_t)FindTask(NULL);}

/* Sockets: bsdsocket.library (AmiTCP-style). The ABI-v11 C SDK has no headers for it, so the calls are
   declared here with the register assignments of the library (as in the ABI-v1 SDK) and the BSD values it
   uses. A library base belongs to the task that opened it, unless the stack lets the tasks of a program
   share one (SBTC_CAN_SHARE_LIBRARY_BASES, AROSTCP of ABI-v1 since November 2026):
   - shared: the program has one base, any thread can use any socket, and the main task closes the base
     after the last thread. Errors reach the calling task through SBTC_ERROR_HOOK.
   - otherwise each task that uses sockets opens its own base on first use, and a socket can be used only
     by the task that made it (sdk_net_* returns NET_FOREIGN). The base is closed when the task ends,
     which closes its sockets.
   A stack without fd.library numbers the sockets of a base itself, from 0. On 64-bit systems its search
   for a free number does not see that a group of 32 is full: it gives out the first number again, and the
   new socket silently takes the place of the old one. So a base with such numbers gets at most 32 sockets
   here, and the next one fails with EMFILE. */
#define NET_NO_STACK 1000
#define NET_FOREIGN 1001
#define NET_TAKEN 1002       /* the wait succeeded, but another thread was faster: try again */
#define NET_AF_INET 2
#define NET_SOCK_STREAM 1
#define NET_FIONBIO 0x8008667eUL
#define NET_SOL_SOCKET 0xffff
#define NET_SO_ERROR 0x1007
#define NET_EINTR 4
#define NET_EIO 5
#define NET_EAGAIN 35
#define NET_EINPROGRESS 36
#define NET_EBADF 9
#define NET_EMFILE 24
#define NET_ENOMEM 12
#define NET_ETIMEDOUT 60
#define NET_EINVAL 22
#define NET_MSG_DONTWAIT 0x80
#define NET_TAG_SET(code) (TAG_USER|((code)<<1)|1)
#define NET_BREAKMASK 1
#define NET_CAN_SHARE_LIBRARY_BASES 51
#define NET_ERROR_HOOK 68
#define NET_NUMBERS 32
#define NET_MAX_FD 1024
typedef struct {uint32_t bits[NET_MAX_FD/32];} net_fdset;
struct net_timeval {int32_t sec;int32_t usec;};
struct net_hostent {char *name;char **aliases;int type;int length;char **addrs;};
/* A library base. `low`: it numbers its sockets from 0. `making`: calls that may add a socket to it. */
struct net_table {struct Library *base;int low;int making;};
/* A task that uses sockets: its last error on the shared base, and its own base when none is shared. */
struct net_task {struct MinNode node;struct Task *task;LONG error;struct net_table own;};
/* A socket. `task` is the task that alone can use it, or NULL on the shared base. */
struct net_sock {struct MinNode node;int64_t handle;struct Task *task;struct net_table *table;int fd;int closing;};
struct net_error_msg {ULONG size;ULONG action;LONG code;};
static struct MinList net_tasks,net_socks;
static struct net_table net_shared;
static struct Hook net_error_hook;
static int net_ready;
static int64_t net_next_handle=1;
static int bs_socket(struct Library *b,int d,int t,int p) {
 return ({AROS_LC3(int,socket,AROS_LCA(int,d,D0),AROS_LCA(int,t,D1),AROS_LCA(int,p,D2),struct Library *,b,5,BSDSocket);});
}
static int bs_bind(struct Library *b,int s,const void *a,int n) {
 return ({AROS_LC3(int,bind,AROS_LCA(int,s,D0),AROS_LCA(const void *,a,A0),AROS_LCA(int,n,D1),struct Library *,b,6,BSDSocket);});
}
static int bs_listen(struct Library *b,int s,int n) {
 return ({AROS_LC2(int,listen,AROS_LCA(int,s,D0),AROS_LCA(int,n,D1),struct Library *,b,7,BSDSocket);});
}
static int bs_accept(struct Library *b,int s,void *a,int *n) {
 return ({AROS_LC3(int,accept,AROS_LCA(int,s,D0),AROS_LCA(void *,a,A0),AROS_LCA(int *,n,A1),struct Library *,b,8,BSDSocket);});
}
static int bs_connect(struct Library *b,int s,const void *a,int n) {
 return ({AROS_LC3(int,connect,AROS_LCA(int,s,D0),AROS_LCA(const void *,a,A0),AROS_LCA(int,n,D1),struct Library *,b,9,BSDSocket);});
}
static int bs_sendto(struct Library *b,int s,const void *m,int n,int f,const void *a,int l) {
 return ({AROS_LC6(int,sendto,AROS_LCA(int,s,D0),AROS_LCA(const void *,m,A0),AROS_LCA(int,n,D1),AROS_LCA(int,f,D2),AROS_LCA(const void *,a,A1),AROS_LCA(int,l,D3),struct Library *,b,10,BSDSocket);});
}
static int bs_send(struct Library *b,int s,const void *m,int n,int f) {
 return ({AROS_LC4(int,send,AROS_LCA(int,s,D0),AROS_LCA(const void *,m,A0),AROS_LCA(int,n,D1),AROS_LCA(int,f,D2),struct Library *,b,11,BSDSocket);});
}
static int bs_recvfrom(struct Library *b,int s,void *m,int n,int f,void *a,int *l) {
 return ({AROS_LC6(int,recvfrom,AROS_LCA(int,s,D0),AROS_LCA(void *,m,A0),AROS_LCA(int,n,D1),AROS_LCA(int,f,D2),AROS_LCA(void *,a,A1),AROS_LCA(int *,l,A2),struct Library *,b,12,BSDSocket);});
}
static int bs_recv(struct Library *b,int s,void *m,int n,int f) {
 return ({AROS_LC4(int,recv,AROS_LCA(int,s,D0),AROS_LCA(void *,m,A0),AROS_LCA(int,n,D1),AROS_LCA(int,f,D2),struct Library *,b,13,BSDSocket);});
}
static int bs_shutdown(struct Library *b,int s,int how) {
 return ({AROS_LC2(int,shutdown,AROS_LCA(int,s,D0),AROS_LCA(int,how,D1),struct Library *,b,14,BSDSocket);});
}
static int bs_setsockopt(struct Library *b,int s,int lv,int o,void *v,int n) {
 return ({AROS_LC5(int,setsockopt,AROS_LCA(int,s,D0),AROS_LCA(int,lv,D1),AROS_LCA(int,o,D2),AROS_LCA(void *,v,A0),AROS_LCA(int,n,D3),struct Library *,b,15,BSDSocket);});
}
static int bs_getsockopt(struct Library *b,int s,int lv,int o,void *v,int *n) {
 return ({AROS_LC5(int,getsockopt,AROS_LCA(int,s,D0),AROS_LCA(int,lv,D1),AROS_LCA(int,o,D2),AROS_LCA(void *,v,A0),AROS_LCA(int *,n,A1),struct Library *,b,16,BSDSocket);});
}
static int bs_getsockname(struct Library *b,int s,void *a,int *n) {
 return ({AROS_LC3(int,getsockname,AROS_LCA(int,s,D0),AROS_LCA(void *,a,A0),AROS_LCA(int *,n,A1),struct Library *,b,17,BSDSocket);});
}
static int bs_getpeername(struct Library *b,int s,void *a,int *n) {
 return ({AROS_LC3(int,getpeername,AROS_LCA(int,s,D0),AROS_LCA(void *,a,A0),AROS_LCA(int *,n,A1),struct Library *,b,18,BSDSocket);});
}
static int bs_ioctl(struct Library *b,int s,unsigned long r,void *v) {
 return ({AROS_LC3(int,IoctlSocket,AROS_LCA(int,s,D0),AROS_LCA(unsigned long,r,D1),AROS_LCA(void *,v,A0),struct Library *,b,19,BSDSocket);});
}
static int bs_close(struct Library *b,int s) {
 return ({AROS_LC1(int,CloseSocket,AROS_LCA(int,s,D0),struct Library *,b,20,BSDSocket);});
}
static int bs_select(struct Library *b,int n,net_fdset *r,net_fdset *w,net_fdset *x,struct net_timeval *t,ULONG *sigs) {
 return ({AROS_LC6(int,WaitSelect,AROS_LCA(int,n,D0),AROS_LCA(net_fdset *,r,A0),AROS_LCA(net_fdset *,w,A1),AROS_LCA(net_fdset *,x,A2),AROS_LCA(struct net_timeval *,t,A3),AROS_LCA(ULONG *,sigs,D1),struct Library *,b,21,BSDSocket);});
}
static LONG bs_errno(struct Library *b) {
 return ({AROS_LC0(LONG,Errno,struct Library *,b,27,BSDSocket);});
}
static struct net_hostent *bs_gethostbyname(struct Library *b,const char *name) {
 return ({AROS_LC1(struct net_hostent *,gethostbyname,AROS_LCA(const char *,name,A0),struct Library *,b,35,BSDSocket);});
}
static ULONG bs_tags(struct Library *b,struct TagItem *tags) {
 return ({AROS_LC1(ULONG,SocketBaseTagList,AROS_LCA(struct TagItem *,tags,A0),struct Library *,b,49,BSDSocket);});
}
/* Under Forbid(). */
static void net_init(void) {
 if(net_ready)return;
 init_min_list(&net_tasks);
 init_min_list(&net_socks);
 net_ready=1;
}
/* Closes the sockets of this task that another task dropped (a task cannot close what it did not make). */
static void net_sweep(struct Library *b) {
 struct Task *me=FindTask(NULL);
 for(;;){
  struct net_sock *s=NULL;
  Forbid();
  if(net_ready)for(struct MinNode *n=net_socks.mlh_Head;n->mln_Succ;n=n->mln_Succ)
   if(((struct net_sock *)n)->task==me&&((struct net_sock *)n)->closing){s=(struct net_sock *)n;Remove((struct Node *)n);break;}
  Permit();
  if(!s)return;
  bs_close(b,s->fd);FreeVec(s);
 }
}
/* Under Forbid(). */
static struct net_task *net_task_self(void) {
 struct Task *me=FindTask(NULL);
 if(net_ready)for(struct MinNode *n=net_tasks.mlh_Head;n->mln_Succ;n=n->mln_Succ)
  if(((struct net_task *)n)->task==me)return (struct net_task *)n;
 return NULL;
}
/* The stack calls this on the task whose call failed. Action 1 sets errno, 2 h_errno. */
AROS_UFH3(static void,net_error_entry,AROS_UFHA(struct Hook *,hook,A0),AROS_UFHA(APTR,object,A2),AROS_UFHA(struct net_error_msg *,msg,A1)) {
 AROS_USERFUNC_INIT
 (void)hook;(void)object;
 if(msg->action==1){Forbid();struct net_task *t=net_task_self();if(t)t->error=msg->code;Permit();}
 AROS_USERFUNC_EXIT
}
/* The signals that end a wait of the stack. */
#define NET_BREAK (SIGBREAKF_CTRL_C|THREAD_KICK)
/* A wait that a signal ended leaves the signal set, and then every later wait would end at once. So one
   break interrupts one call: it is taken back here, unless the program is ending. Returns whether there
   was one. */
static int net_take_break(void) {
 Forbid();
 int taken=!exit_requested && (SetSignal(0,0)&NET_BREAK)!=0;
 if(taken)SetSignal(0,NET_BREAK);
 Permit();
 return taken;
}
/* The error of the calling task's last call, which failed. */
static int net_errno(struct Library *b) {
 LONG code;
 Forbid();
 if(b==net_shared.base){struct net_task *t=net_task_self();code=t?t->error:0;if(t)t->error=0;Permit();}
 else{Permit();code=bs_errno(b);}
 if(code==NET_EINTR)(void)net_take_break();
 return code>0?(int)code:NET_EIO;
}
/* A new base, whose waits end with THREAD_KICK too, so that a thread that waits for the network does not
   hold up the end of the program. */
static struct Library *net_open(void) {
 struct Library *b=OpenLibrary((CONST_STRPTR)"bsdsocket.library",3);
 if(b){struct TagItem tags[]={{NET_TAG_SET(NET_BREAKMASK),NET_BREAK},{TAG_DONE,0}};(void)bs_tags(b,tags);}
 return b;
}
/* The base for the calling task, opened on first use. *err is 0, NET_EINTR when the program is ending, or
   NET_NO_STACK when the library cannot be opened. */
static struct net_table *net_base(int *err) {
 *err=0;
 if(exit_requested){*err=NET_EINTR;return NULL;}
 Forbid();net_init();
 struct net_task *t=net_task_self();
 if(t&&net_shared.base){Permit();return &net_shared;}
 if(t&&t->own.base){Permit();net_sweep(t->own.base);return &t->own;}
 Permit();
 if(!t){
  t=(struct net_task *)AllocVec(sizeof(*t),MEMF_PUBLIC|MEMF_CLEAR);
  if(!t){*err=NET_ENOMEM;return NULL;}
  t->task=FindTask(NULL);
  Forbid();AddTail((struct List *)&net_tasks,(struct Node *)&t->node);
  int shared=net_shared.base!=NULL;Permit();
  if(shared)return &net_shared;
 }
 struct Library *b=net_open();
 if(!b){*err=NET_NO_STACK;return NULL;}
 /* The hook comes first: from the moment the base is shared, any task can fail on it. */
 net_error_hook.h_Entry=(APTR)net_error_entry;
 struct TagItem share[]={{NET_TAG_SET(NET_ERROR_HOOK),(IPTR)&net_error_hook},{NET_TAG_SET(NET_CAN_SHARE_LIBRARY_BASES),1},{TAG_DONE,0}};
 if(bs_tags(b,share)==0){
  /* Two threads can get here at once: the first base is the program's. */
  Forbid();
  struct Library *spare=net_shared.base?b:NULL;
  if(!spare)net_shared.base=b;
  Permit();
  if(spare)CloseLibrary(spare);
  return &net_shared;
 }
 t->own.base=b;
 return &t->own;
}
/* Called by the ending task: closes its sockets and its base. The main task ends last and closes the
   shared base, with every socket on it. */
static void net_task_end(void) {
 struct Task *me=FindTask(NULL);
 struct Library *b=NULL,*shared=NULL;
 Forbid();
 struct net_task *t=net_task_self();
 if(t){b=t->own.base;Remove((struct Node *)&t->node);}
 int last=owner_is_current();
 if(last){shared=net_shared.base;net_shared.base=NULL;net_shared.low=0;net_shared.making=0;}
 if(net_ready)for(struct MinNode *n=net_socks.mlh_Head,*next;n->mln_Succ;n=next){
  struct Task *of=((struct net_sock *)n)->task;
  next=n->mln_Succ;
  if(of==me||(last&&!of)){Remove((struct Node *)n);FreeVec(n);}
 }
 Permit();
 if(b)CloseLibrary(b);
 if(shared)CloseLibrary(shared);
 if(t)FreeVec(t);
}
/* Reserves a number for a new socket. Returns 0 when the base has none left (see above). */
static int net_reserve(struct net_table *t) {
 Forbid();
 int used=t->making;
 if(t->low)for(struct MinNode *n=net_socks.mlh_Head;n->mln_Succ;n=n->mln_Succ)
  if(((struct net_sock *)n)->table==t)used++;
 int ok=!t->low||used<NET_NUMBERS;
 if(ok)t->making++;
 Permit();
 return ok;
}
static void net_unreserve(struct net_table *t) {Forbid();t->making--;Permit();}
/* The record of a new socket, in the place of its reservation. Returns its handle, or a negative errno. */
static int64_t net_sock_new(struct net_table *t,int fd) {
 struct net_sock *s=(struct net_sock *)AllocVec(sizeof(*s),MEMF_PUBLIC|MEMF_CLEAR);
 if(!s){bs_close(t->base,fd);net_unreserve(t);return -NET_ENOMEM;}
 s->task=t==&net_shared?NULL:FindTask(NULL);s->table=t;s->fd=fd;
 Forbid();
 if(fd<3)t->low=1;   /* fd.library keeps 0 to 2 for the standard streams */
 int64_t handle=s->handle=net_next_handle++;
 AddTail((struct List *)&net_socks,(struct Node *)&s->node);t->making--;
 Permit();
 return handle;
}
/* The socket of a handle for the calling task. Returns NULL with *err set: NET_EBADF, or NET_FOREIGN when
   only another task can use it. */
static struct net_sock *net_sock_find(int64_t h,int *err) {
 struct Task *me=FindTask(NULL);
 struct net_sock *found=NULL;
 Forbid();
 if(net_ready)for(struct MinNode *n=net_socks.mlh_Head;n->mln_Succ;n=n->mln_Succ)
  if(((struct net_sock *)n)->handle==h){found=(struct net_sock *)n;break;}
 /* The task that owns a socket frees its record: it can be gone after Permit(). */
 *err=!found||found->closing?NET_EBADF:found->task&&found->task!=me?NET_FOREIGN:0;
 Permit();
 return *err?NULL:found;
}
/* Waits until the socket can be read or written. Returns 1 when ready, 0 on timeout, a negative errno on
   failure. A negative timeout waits without end. The stack refuses a time of more than 100000000 seconds, so a
   long one is waited for in parts. */
#define NET_WAIT_SECONDS 1000000
static int net_wait(struct Library *b,int fd,int for_write,int64_t timeout_ms) {
 if(fd<0||fd>=NET_MAX_FD)return -NET_EMFILE;
 for(;;){
  net_fdset set;for(int i=0;i<NET_MAX_FD/32;i++)set.bits[i]=0;
  set.bits[fd>>5]|=1UL<<(fd&31);
  struct net_timeval tv;struct net_timeval *tp=NULL;
  int64_t part=timeout_ms>(int64_t)NET_WAIT_SECONDS*1000?(int64_t)NET_WAIT_SECONDS*1000:timeout_ms;
  if(timeout_ms>=0){tv.sec=(int32_t)(part/1000);tv.usec=(int32_t)((part%1000)*1000);tp=&tv;}
  int r=bs_select(b,fd+1,for_write?NULL:&set,for_write?&set:NULL,NULL,tp,NULL);
  if(r<0)return -net_errno(b);
  if(r>0)return 1;
  timeout_ms-=part;
  if(timeout_ms<=0)return 0;
 }
}
#define NET_ENTER(h,s,b) int e_=0;struct net_sock *s=net_sock_find((h),&e_);if(!s)return -e_;\
struct net_table *t_=net_base(&e_);if(!t_)return -e_;\
 struct Library *b=t_->base;
/* A wait before a call shows only that the call would not have waited: on the shared base another thread can
   be faster, and there can be room for a part of the data only. So the call itself must not wait after it, and
   NET_TAKEN asks the caller to start again. A stack that does not share its bases does not know MSG_DONTWAIT
   for sending (ABI-v11); there only this task uses the socket, so it is switched to not blocking for the call. A
   timeout is only given for a socket that blocks (std passes none for one that does not). */
#define NET_AFTER_WAIT(flags) (timeout_ms>=0&&t_==&net_shared?(flags)|NET_MSG_DONTWAIT:(flags))
#define NET_COUNT(r) do{if((r)>=0)return (r);int c_=net_errno(b);return -(int64_t)(c_==NET_EAGAIN&&timeout_ms>=0?NET_TAKEN:c_);}while(0)
#define NET_SEND(r,call) do{long on_=1,off_=0;int own_=timeout_ms>=0&&t_!=&net_shared,e_=0;\
 if(own_)bs_ioctl(b,s->fd,NET_FIONBIO,&on_);\
 (r)=(call);if((r)<0)e_=net_errno(b);\
 if(own_)bs_ioctl(b,s->fd,NET_FIONBIO,&off_);\
 if((r)<0)return -(int64_t)(e_==NET_EAGAIN&&timeout_ms>=0?NET_TAKEN:e_);}while(0)
/* 0 when sockets can be used (a stack is running), else NET_NO_STACK. */
int sdk_net_probe(void) {int e=0;return net_base(&e)?0:e;}
/* A new socket: its handle (greater than 0), or a negative errno. */
int64_t sdk_net_socket(int domain,int type) {
 int e=0;struct net_table *t=net_base(&e);if(!t)return -e;
 if(!net_reserve(t))return -NET_EMFILE;
 int fd=bs_socket(t->base,domain,type,0);
 if(fd<0){e=net_errno(t->base);net_unreserve(t);return -e;}
 return net_sock_new(t,fd);
}
int sdk_net_close(int64_t h) {
 struct Task *me=FindTask(NULL);struct net_sock *s=NULL;struct Library *b=NULL;
 Forbid();
 if(net_ready)for(struct MinNode *n=net_socks.mlh_Head;n->mln_Succ;n=n->mln_Succ)
  if(((struct net_sock *)n)->handle==h){s=(struct net_sock *)n;break;}
 if(s&&s->task&&s->task!=me){s->closing=1;s=NULL;}   /* its base closes it, at the latest when that task ends */
 if(s)b=s->table->base;
 Permit();
 if(!s)return 0;
 bs_close(b,s->fd);
 Forbid();Remove((struct Node *)&s->node);Permit();   /* only now is its number free */
 FreeVec(s);return 0;
}
int sdk_net_bind(int64_t h,const void *addr,int len) {NET_ENTER(h,s,b) return bs_bind(b,s->fd,addr,len)<0?-net_errno(b):0;}
int sdk_net_listen(int64_t h,int backlog) {NET_ENTER(h,s,b) return bs_listen(b,s->fd,backlog)<0?-net_errno(b):0;}
/* Accepts a connection: the new socket's handle, or a negative errno. */
int64_t sdk_net_accept(int64_t h,void *addr,int *len,int64_t timeout_ms) {
 NET_ENTER(h,s,b)
 if(timeout_ms>=0){int w=net_wait(b,s->fd,0,timeout_ms);if(w<0)return w;if(w==0)return -NET_EAGAIN;}
 if(!net_reserve(t_))return -NET_EMFILE;
 int fd=bs_accept(b,s->fd,addr,len);
 if(fd<0){int e=net_errno(b);net_unreserve(t_);return -e;}
 return net_sock_new(t_,fd);
}
int sdk_net_connect(int64_t h,const void *addr,int len,int64_t timeout_ms) {
 NET_ENTER(h,s,b)
 if(timeout_ms<0)return bs_connect(b,s->fd,addr,len)<0?-net_errno(b):0;
 long on=1,off=0;
 bs_ioctl(b,s->fd,NET_FIONBIO,&on);
 int r=bs_connect(b,s->fd,addr,len);int result=0;
 if(r<0){
  int err=net_errno(b);
  if(err!=NET_EINPROGRESS)result=-err;
  else{
   int w=net_wait(b,s->fd,1,timeout_ms);
   if(w<0)result=w;else if(w==0)result=-NET_ETIMEDOUT;
   else{int so=0,sl=(int)sizeof(so);bs_getsockopt(b,s->fd,NET_SOL_SOCKET,NET_SO_ERROR,&so,&sl);result=-so;}
  }
 }
 bs_ioctl(b,s->fd,NET_FIONBIO,&off);
 return result;
}
/* Sends or receives, with an optional wait first (timeout_ms below 0: none). Returns a count or a negative errno. */
int64_t sdk_net_send(int64_t h,const void *data,size_t n,int flags,int64_t timeout_ms) {
 NET_ENTER(h,s,b)
 if(timeout_ms>=0){int w=net_wait(b,s->fd,1,timeout_ms);if(w<0)return w;if(w==0)return -NET_EAGAIN;}
 int r;NET_SEND(r,bs_send(b,s->fd,data,(int)(n>0x7fffffffu?0x7fffffff:n),NET_AFTER_WAIT(flags)));
 return r;
}
int64_t sdk_net_recv(int64_t h,void *data,size_t n,int flags,int64_t timeout_ms) {
 NET_ENTER(h,s,b)
 if(timeout_ms>=0){int w=net_wait(b,s->fd,0,timeout_ms);if(w<0)return w;if(w==0)return -NET_EAGAIN;}
 int r=bs_recv(b,s->fd,data,(int)(n>0x7fffffffu?0x7fffffff:n),NET_AFTER_WAIT(flags));
 NET_COUNT(r);
}
int64_t sdk_net_sendto(int64_t h,const void *data,size_t n,int flags,const void *addr,int len,int64_t timeout_ms) {
 NET_ENTER(h,s,b)
 if(timeout_ms>=0){int w=net_wait(b,s->fd,1,timeout_ms);if(w<0)return w;if(w==0)return -NET_EAGAIN;}
 int r;NET_SEND(r,bs_sendto(b,s->fd,data,(int)(n>0x7fffffffu?0x7fffffff:n),NET_AFTER_WAIT(flags),addr,len));
 return r;
}
int64_t sdk_net_recvfrom(int64_t h,void *data,size_t n,int flags,void *addr,int *len,int64_t timeout_ms) {
 NET_ENTER(h,s,b)
 if(timeout_ms>=0){int w=net_wait(b,s->fd,0,timeout_ms);if(w<0)return w;if(w==0)return -NET_EAGAIN;}
 int r=bs_recvfrom(b,s->fd,data,(int)(n>0x7fffffffu?0x7fffffff:n),NET_AFTER_WAIT(flags),addr,len);
 NET_COUNT(r);
}
int sdk_net_sockname(int64_t h,int peer,void *addr,int *len) {
 NET_ENTER(h,s,b)
 int r=peer?bs_getpeername(b,s->fd,addr,len):bs_getsockname(b,s->fd,addr,len);
 return r<0?-net_errno(b):0;
}
int sdk_net_shutdown(int64_t h,int how) {NET_ENTER(h,s,b) return bs_shutdown(b,s->fd,how)<0?-net_errno(b):0;}
int sdk_net_setsockopt(int64_t h,int level,int option,const void *value,int len) {
 NET_ENTER(h,s,b) return bs_setsockopt(b,s->fd,level,option,(void *)value,len)<0?-net_errno(b):0;
}
int sdk_net_getsockopt(int64_t h,int level,int option,void *value,int *len) {
 NET_ENTER(h,s,b) return bs_getsockopt(b,s->fd,level,option,value,len)<0?-net_errno(b):0;
}
int sdk_net_nonblocking(int64_t h,int on) {
 NET_ENTER(h,s,b) long v=on?1:0;return bs_ioctl(b,s->fd,NET_FIONBIO,&v)<0?-net_errno(b):0;
}
/* Looks a host name up: stores up to `max` IPv4 addresses (4 bytes each, network order) and returns their
   count, 0 when the name is unknown, or a negative errno. */
int sdk_net_resolve(const char *name,uint8_t *out,int max) {
 int e=0;struct net_table *t=net_base(&e);if(!t)return -e;
 /* The stack asks name servers through a socket of the same base: with none left, through a base of its own. */
 int reserved=net_reserve(t);
 struct Library *b=reserved?t->base:net_open();if(!b)return -NET_EMFILE;
 int n=0;
 static struct SignalSemaphore lock;static int lock_ready;
 int locked=b==net_shared.base;   /* the answer lies in the base until its next lookup */
 if(locked){Forbid();if(!lock_ready){InitSemaphore(&lock);lock_ready=1;}Permit();ObtainSemaphore(&lock);}
 struct net_hostent *h=bs_gethostbyname(b,name);
 if(h&&h->type==NET_AF_INET&&h->length==4&&h->addrs)
  for(char **a=h->addrs;*a&&n<max;a++,n++){for(int i=0;i<4;i++)out[n*4+i]=(uint8_t)(*a)[i];}
 if(locked)ReleaseSemaphore(&lock);
 if(reserved)net_unreserve(t);else CloseLibrary(b);
 return n==0&&(exit_requested||net_take_break())?-NET_EINTR:n;
}

/* The C library keeps one errno for all tasks of a program, and a call can set it and then wait
   (ABI-v1's open() frees memory to a pool after setting it), so std reads it under this lock once a
   second thread exists. Returns a token for sdk_clib_unlock. */
/* A waiter for the lock; it is given the lock by the task that releases it, in the order of arrival.
   A lock that the releasing task could take back at once would starve the others: a signal does not
   make a task of the same priority run, and the holder keeps the CPU (measured). */
struct clib_waiter {
 struct MinNode node;
 struct Task *task;
 ULONG mask;
};
int sdk_clib_lock(void) {
 if(!threads_started)return 0;
 struct Task *me=FindTask(NULL);
 Forbid();
 if(!clib_owner || clib_owner==me){clib_owner=me;clib_depth++;Permit();return 1;}
 BYTE signal=AllocSignal(-1);
 struct clib_waiter w;w.task=me;w.mask=signal>=0?1UL<<signal:0;
 AddTail((struct List *)&clib_waiters,(struct Node *)&w.node);
 while(clib_owner!=me){
  if(w.mask)Wait(w.mask);else{Permit();Delay(1);Forbid();}
 }
 clib_depth=1;
 Permit();
 if(signal>=0)FreeSignal(signal);
 return 1;
}
void sdk_clib_unlock(int token) {
 if(!token)return;
 Forbid();
 if(--clib_depth==0){
  struct clib_waiter *next=(struct clib_waiter *)RemHead((struct List *)&clib_waiters);
  clib_owner=next?next->task:NULL;
  if(next && next->mask)Signal(next->task,next->mask);
 }
 Permit();
}

/* Gives the lock back however often the calling task holds it: it will not return to the code that would. */
static void clib_leave(void) {
 if(clib_owner!=FindTask(NULL))return;
 clib_depth=1;sdk_clib_unlock(1);
}

/* A futex on Exec signals: wait while *address == expected, until sdk_futex_wake, the timeout
   (microseconds; negative is none) or a THREAD_KICK. Returns 1 for a timeout, 0 otherwise; a return
   can be spurious, as a futex's can. timer.device adds the time since the start to the timeout in 32 bits
   of seconds, so a longer one than FUTEX_SECONDS (34 years) is cut and its end is a spurious return. */
#define FUTEX_SECONDS (1ULL<<30)
int sdk_futex_wait(volatile uint32_t *address,uint32_t expected,int64_t timeout_us) {
 BYTE signal=AllocSignal(-1);
 if(signal<0){Delay(1);return 0;}
 struct MsgPort *port=NULL;struct timerequest *timer=NULL;int timer_open=0;
 if(timeout_us>=0){
  port=CreateMsgPort();
  if(port)timer=(struct timerequest *)CreateIORequest(port,sizeof(*timer));
  if(timer && !OpenDevice((CONST_STRPTR)TIMERNAME,UNIT_MICROHZ,(struct IORequest *)timer,0))timer_open=1;
 }
 struct futex_waiter w;w.address=address;w.task=FindTask(NULL);w.mask=1UL<<signal;w.woken=0;
 int timed_out=0,cut=0;
 Forbid();threads_init();
 if(*address==expected && !exit_requested && (timeout_us<0 || timer_open)){
  AddTail((struct List *)&futex_list,(struct Node *)&w.node);
  ULONG wait=w.mask|THREAD_KICK;
  if(timer_open){
   uint64_t us=(uint64_t)timeout_us;
   if(us>FUTEX_SECONDS*1000000ULL){us=FUTEX_SECONDS*1000000ULL;cut=1;}
   timer->tr_node.io_Command=TR_ADDREQUEST;timer->tr_time.tv_secs=(ULONG)(us/1000000);timer->tr_time.tv_micro=(ULONG)(us%1000000);
   SendIO((struct IORequest *)timer);wait|=1UL<<port->mp_SigBit;
  }
  for(;;){
   ULONG got=Wait(wait);
   if(w.woken || (got&THREAD_KICK))break;
   if(timer_open && CheckIO((struct IORequest *)timer)){timed_out=!cut;break;}
  }
  if(!w.woken)Remove((struct Node *)&w.node);
 }
 else if(timeout_us>=0 && !timer_open && *address==expected){Permit();Delay(1);Forbid();timed_out=1;}
 Permit();
 if(timer_open){
  if(!CheckIO((struct IORequest *)timer))AbortIO((struct IORequest *)timer);
  WaitIO((struct IORequest *)timer);CloseDevice((struct IORequest *)timer);
 }
 if(timer)DeleteIORequest((struct IORequest *)timer);
 if(port)DeleteMsgPort(port);
 FreeSignal(signal);
 return timed_out && !w.woken;
}
/* Wakes up to count waiters on address; returns how many. */
int sdk_futex_wake(volatile uint32_t *address,int count) {
 int woken=0;
 Forbid();threads_init();
 struct MinNode *n=futex_list.mlh_Head;
 while(n->mln_Succ && woken<count){
  struct MinNode *next=n->mln_Succ;struct futex_waiter *w=(struct futex_waiter *)n;
  if(w->address==address){Remove((struct Node *)n);w->woken=1;Signal(w->task,w->mask);woken++;}
  n=next;
 }
 Permit();
 return woken;
}

/* Task storage slots for std's thread-local keys: in task.resource on ABI-v1, in exec.library
   (version 51) on ABI-v11. A new process starts with every slot at 0. */
#ifndef AMI_RUST_ABI11
static int task_storage_ready(void) {
 if(!TaskResBase)TaskResBase=OpenResource((CONST_STRPTR)"task.resource");
 return TaskResBase!=NULL;
}
#define TS_ALLOC() AllocTaskStorageSlot()
#define TS_FREE(slot) FreeTaskStorageSlot(slot)
#define TS_SET(slot,value) SetTaskStorageSlot((slot),(value))
#define TS_GET(slot) GetTaskStorageSlot(slot)
#else
static int task_storage_ready(void) {return SysBase->LibNode.lib_Version>=51;}
/* The vectors of exec.library 51 (defines/exec.h of the SDK), without the version marker. */
#define TS_ALLOC() AROS_LC0(LONG,AllocTaskStorageSlot,struct ExecBase *,SysBase,180,Exec)
#define TS_FREE(slot) AROS_LC1NR(VOID,FreeTaskStorageSlot,AROS_LCA(LONG,(slot),D0),struct ExecBase *,SysBase,181,Exec)
#define TS_SET(slot,value) AROS_LC2(BOOL,SetTaskStorageSlot,AROS_LCA(LONG,(slot),D0),AROS_LCA(IPTR,(value),D1),struct ExecBase *,SysBase,184,Exec)
#define TS_GET(slot) AROS_LC1(IPTR,GetTaskStorageSlot,AROS_LCA(LONG,(slot),D0),struct ExecBase *,SysBase,185,Exec)
#endif
/* The slots this program has allocated. A slot is a number for the whole system, so they are freed
   when the program ends (tls_release_all); measured, about five slots were left per run otherwise. */
static long *tls_slots;
static int tls_count,tls_capacity;
long sdk_tls_alloc(void) {
 if(!task_storage_ready())return 0;
 long slot=TS_ALLOC();
 if(slot<=0)return slot;
 /* Several threads can get here at once, so the place is taken in the same Forbid() that finds it. */
 Forbid();
 if(tls_count==tls_capacity){
  int capacity=tls_capacity?tls_capacity*2:32;
  long *bigger=(long *)AllocVec(capacity*sizeof(long),MEMF_ANY);
  if(!bigger){Permit();TS_FREE(slot);return 0;}
  for(int i=0;i<tls_count;i++)bigger[i]=tls_slots[i];
  if(tls_slots)FreeVec(tls_slots);
  tls_slots=bigger;tls_capacity=capacity;
 }
 tls_slots[tls_count++]=slot;
 Permit();
 return slot;
}
void sdk_tls_free(long slot) {
 if(!task_storage_ready())return;
 Forbid();
 for(int i=0;i<tls_count;i++)if(tls_slots[i]==slot){tls_slots[i]=tls_slots[--tls_count];break;}
 Permit();
 TS_FREE(slot);
}
/* At the end of the program, after its threads: the program runs in the shell's process, which keeps
   its slot values after the program has ended. A later program that gets the same slot would read
   this program's value in that process, so the value is cleared before the slot is freed. */
static void tls_release_all(void) {
 if(tls_count && task_storage_ready())for(int i=0;i<tls_count;i++){TS_SET(tls_slots[i],0);TS_FREE(tls_slots[i]);}
 FreeVec(tls_slots);
 tls_slots=NULL;tls_count=0;tls_capacity=0;
}
int sdk_tls_set(long slot,uintptr_t value) {return task_storage_ready()?TS_SET(slot,(IPTR)value):0;}
uintptr_t sdk_tls_get(long slot) {return task_storage_ready()?(uintptr_t)TS_GET(slot):0;}

static int own(uint64_t key,SdkError *e) {
 clear_error(e);
 if (!active || closing || key!=context_key || !owner_is_current()) return refuse(e,4,0);
 return 0;
}
static int index_of(uint64_t token,unsigned kind,size_t cap) {
 size_t slot=(size_t)(token&SLOT_LIMIT);
 if (!token || (token>>56)!=kind || !slot || slot>cap) return -1;
 return (int)(slot-1);
}
static void *registry_alloc(size_t size) {
 if(!registry_pool || test_hit(15))return NULL;
 void *record=AllocPooled(registry_pool,size);
 if(record)memset(record,0,size);
 return record;
}
static void registry_free(void *record,size_t size) {if(record)FreePooled(registry_pool,record,size);}
static void *record_find(const struct Registry *registry,uint64_t token,unsigned kind) {
 int i=index_of(token,kind,registry->capacity);
 if(i<0 || !registry->items[i] || *(uint64_t *)registry->items[i]!=token)return NULL;
 return registry->items[i];
}
/* Reserves a zeroed record carrying a fresh token. Table growth, record
   allocation and token exhaustion all refuse without changing the registry. */
static void *record_new(struct Registry *registry,unsigned kind,size_t size,SdkError *e) {
 if(registry->count>=slot_limit){refuse(e,3,(int64_t)slot_limit);return NULL;}
 size_t i=0;
 while(i<registry->capacity && registry->items[i])++i;
 if(i==registry->capacity){
  size_t grown=registry->capacity?registry->capacity*2:8;
  if(grown>SLOT_LIMIT)grown=(size_t)SLOT_LIMIT;
  void **items=(void **)registry_alloc(grown*sizeof(void *));
  if(!items){refuse(e,1,ERROR_NO_FREE_STORE);return NULL;}
  for(size_t k=0;k<registry->capacity;k++)items[k]=registry->items[k];
  registry_free(registry->items,registry->capacity*sizeof(void *));
  registry->items=items;registry->capacity=grown;
 }
 uint64_t token=next_token(kind,i);if(!token){refuse(e,3,0);return NULL;}
 void *record=registry_alloc(size);if(!record){refuse(e,1,ERROR_NO_FREE_STORE);return NULL;}
 *(uint64_t *)record=token;registry->items[i]=record;++registry->count;return record;
}
#ifdef AMI_SDK_TESTING
/* Qualification control: a small token space makes Limit exhaustion testable
   without exhausting memory. Zero restores the production value. */
void sdk_test_slot_limit(uint64_t limit) {slot_limit=limit && limit<SLOT_LIMIT?limit:SLOT_LIMIT;}
#endif
static void record_release(struct Registry *registry,void *record,size_t size) {
 size_t slot=(size_t)(*(uint64_t *)record&SLOT_LIMIT);
 registry->items[slot-1]=NULL;--registry->count;registry_free(record,size);
}
static int byte_name(const uint8_t *p) {
 if (!p) return 0;
 for(size_t i=0;i<128;i++)if(!p[i])return 1;
 return 0;
}
static int argument_gate(int argc,char **argv) {
 if(argc<=0 || !argv)return 10;
 for(int i=0;i<argc;i++)if(!argv[i])return 10;
 return 0;
}
/* ---- Start from Workbench ----
   The C start-up then has no arguments, and WBenchMsg holds the icons that the user chose: the program
   first, then the files that it shall open. They become the arguments of the program, as full paths, for
   Context::args and for std::env::args alike. The memory belongs to registry_pool. */
struct AmiWBName { BPTR lock;const char *name; };
struct AmiWBStartup {   /* struct WBStartup, which the headers of ABI-v11 in the toolchain lack */
 struct Message message;struct MsgPort *process;BPTR segment;LONG num_args;char *tool_window;struct AmiWBName *arg_list;
};
extern struct AmiWBStartup *WBenchMsg;
extern int __argc;
extern char **__argv;
static char *workbench_path(const struct AmiWBName *from) {
 const char *name=from->name?from->name:"";
 for(ULONG size=256;size<=32768;size*=2){
  char *path=(char *)AllocPooled(registry_pool,size);if(!path)return NULL;
  path[0]=0;
  if((!from->lock || NameFromLock(from->lock,(STRPTR)path,(LONG)size)) &&
     (!name[0] || AddPart((STRPTR)path,(CONST_STRPTR)name,size)))return path;
  FreePooled(registry_pool,path,size);
 }
 /* A lock without a name, which a file system may have: the name alone is better than nothing. */
 size_t size=strlen(name)+1;char *path=(char *)AllocPooled(registry_pool,(ULONG)size);
 if(path)memcpy(path,name,size);
 return path;
}
static int workbench_arguments(void) {
 LONG count=WBenchMsg->arg_list && WBenchMsg->num_args>0?WBenchMsg->num_args:0;
 char **list=(char **)AllocPooled(registry_pool,(ULONG)(((size_t)count+1)*sizeof(char *)));
 if(!list)return -1;
 for(LONG i=0;i<count;i++)if(!(list[i]=workbench_path(&WBenchMsg->arg_list[i])))return -1;
 list[count]=NULL;__argv=list;__argc=(int)count;
 return 0;
}
int sdk_from_workbench(void) {return WBenchMsg!=NULL;}
int sdk_begin(int argc,char **argv) {
 if(!WBenchMsg){int invalid=argument_gate(argc,argv);if(invalid)return invalid;}
 if(initialized || active || closing || !SysBase || !DOSBase)return 20;
 if(!compatible_exec(&SysBase->LibNode) || !compatible_dos(&DOSBase->dl_lib))return 20;
 initialized=1;owner=current_task();if(!owner)return 20;
 mandatory_dos=test_hit(13)?NULL:OpenLibrary((CONST_STRPTR)"dos.library",0);if(!mandatory_dos){owner=NULL;return 20;}
 argument_count=argc;arguments=argv;context_key=next_token(0x41,0);
 if(!context_key){CloseLibrary(mandatory_dos);mandatory_dos=NULL;owner=NULL;return 20;}
 registry_pool=CreatePool(MEMF_ANY,8192,2048);
 if(!registry_pool){CloseLibrary(mandatory_dos);mandatory_dos=NULL;owner=NULL;context_key=0;return 20;}
 if(WBenchMsg){
  if(workbench_arguments()){
   DeletePool(registry_pool);registry_pool=NULL;CloseLibrary(mandatory_dos);mandatory_dos=NULL;
   owner=NULL;context_key=0;__argc=0;return 20;
  }
  argument_count=__argc;arguments=__argv;
 }
 program_file_remember();
 main_streams[0]=Input();main_streams[1]=Output();main_streams[2]=ErrorOutput();
 claimed=0;active=1;return 0;
}
uint64_t sdk_context(void) {return active && !closing && owner_is_current()?context_key:0;}
uint64_t sdk_claim_context(void) {uint64_t key=sdk_context();if(!key||claimed)return 0;claimed=1;return key;}
size_t sdk_arg_count(uint64_t key) {return own(key,NULL)==0?(size_t)argument_count:0;}
const uint8_t *sdk_arg(uint64_t key,size_t i,size_t *length) {
 if(own(key,NULL)||!length||i>=(size_t)argument_count)return NULL;
 const uint8_t *p=(const uint8_t *)arguments[i];*length=0;while(p[*length])++*length;return p;
}
void *sdk_alloc(size_t size,size_t align) {
 AmiSdkAllocationLayout layout;size_t next_charge;
 if(!active || closing || !owner_is_current() || ami_sdk_diagnostic_depth ||
    !ami_sdk_allocation_layout(size,align,sizeof(struct Block),&layout) ||
    !ami_sdk_allocation_add_charge(stats.backing_charge,layout.charge,&next_charge)){++stats.refusals;return NULL;}
 if(test_hit(9)){++stats.refusals;return NULL;}
 struct Block *b=(struct Block *)AllocMem(layout.total,MEMF_ANY);if(!b){++stats.refusals;return NULL;}
 uintptr_t user_address;
 if(!ami_sdk_allocation_user_address((uintptr_t)b,&layout,&user_address)){
  FreeMem(b,layout.total);++stats.refusals;return NULL;
 }
 b->user=(void *)user_address;
 b->size=size;b->align=align;b->total=layout.total;b->charge=layout.charge;b->prev=NULL;b->next=blocks;
 if(blocks)blocks->prev=b;
 blocks=b;
 ++stats.blocks;stats.backing_charge=next_charge;if(stats.backing_charge>stats.peak_charge)stats.peak_charge=stats.backing_charge;
 return b->user;
}
void sdk_dealloc(void *p,size_t size,size_t align) {
 if(!active || closing || !owner_is_current()){++stats.refusals;return;}
 struct Block *b=blocks;while(b && b->user!=p)b=b->next;
 if(!b || b->size!=size || b->align!=align){++stats.refusals;return;}
 if(b->prev)b->prev->next=b->next;else blocks=b->next;
 if(b->next)b->next->prev=b->prev;
 size_t total=b->total;--stats.blocks;stats.backing_charge-=b->charge;FreeMem(b,total);
}
void sdk_diagnostic(const uint8_t *label,size_t length,uint64_t code) {
 uint8_t buffer[256];size_t n=0;
 ++ami_sdk_diagnostic_depth;
#ifdef AMI_SDK_TESTING
 if(test_hit(14) || (secondary_on_diagnostic && closing)){secondary_on_diagnostic=0;sdk_fatal(14);}
 /* Positive detection controls allocate inside the actual SDK diagnostic
    window. The pool is created before entry, so pool use cannot hide here. */
 uint32_t probe=diagnostic_probe;diagnostic_probe=0;
 if(probe)ami_test_measurement_expected(probe);
 if(probe==1){APTR p=AllocMem(1,MEMF_ANY);if(p)FreeMem(p,1);}
 if(probe==2){void *p=malloc(1);if(p){*(volatile uint8_t *)p=0x61;__asm__ volatile(""::"r"(p):"memory");free(p);}}
 if(probe==3 && diagnostic_pool){APTR p=AllocPooled(diagnostic_pool,1);if(p)FreePooled(diagnostic_pool,p,1);}
 if(probe)ami_test_measurement_expected(0);
#endif
 if(label){if(length>230)length=230;for(size_t i=0;i<length;i++)buffer[n++]=label[i];}
 buffer[n++]=' ';uint8_t digits[20];size_t k=0;
 do{digits[k++]=(uint8_t)('0'+code%10);code/=10;}while(code && k<20);
 while(k)buffer[n++]=digits[--k];
 buffer[n++]='\n';
 for(size_t i=0;i<n;i++)RawPutChar(buffer[i]);
 --ami_sdk_diagnostic_depth;
}
SdkStats sdk_stats(void) {return stats;}
uint64_t sdk_library_open(uint64_t key,const uint8_t *name,uint16_t version,SdkError *e) {
 if(own(key,e))return 0;
 if(!byte_name(name)){refuse(e,2,0);return 0;}
 struct LibSlot *slot=(struct LibSlot *)record_new(&libraries,KIND_LIBRARY,sizeof(*slot),e);if(!slot)return 0;
 struct Library *l=OpenLibrary((CONST_STRPTR)name,version);
 if(!l){record_release(&libraries,slot,sizeof(*slot));refuse(e,1,0);return 0;}
 slot->handle=l;++stats.libraries;return slot->token;
}
void *sdk_library_base(uint64_t key,uint64_t token) {
 if(own(key,NULL))return NULL;
 struct LibSlot *slot=(struct LibSlot *)record_find(&libraries,token,KIND_LIBRARY);
 if(!slot || !slot->handle){refuse(NULL,5,0);return NULL;}
 return slot->handle;
}
int sdk_library_close(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct LibSlot *slot=(struct LibSlot *)record_find(&libraries,token,KIND_LIBRARY);
 if(!slot || !slot->handle)return refuse(e,5,0);
 struct Library *l=slot->handle;record_release(&libraries,slot,sizeof(*slot));--stats.libraries;CloseLibrary(l);return 0;
}
uint64_t sdk_file_open(uint64_t key,const uint8_t *path,int32_t mode,SdkError *e) {
 if(own(key,e))return 0;
 if(!byte_name(path) || mode<0 || mode>2){refuse(e,2,0);return 0;}
 struct FileSlot *slot=(struct FileSlot *)record_new(&files,KIND_FILE,sizeof(*slot),e);if(!slot)return 0;
 BPTR f=Open((CONST_STRPTR)path,mode==0?MODE_OLDFILE:mode==1?MODE_NEWFILE:MODE_READWRITE);
 if(!f){SIPTR error=IoErr();record_release(&files,slot,sizeof(*slot));refuse(e,1,error);return 0;}
 slot->handle=f;++stats.files;return slot->token;
}
int sdk_file_close(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct FileSlot *slot=(struct FileSlot *)record_find(&files,token,KIND_FILE);
 if(!slot || !slot->handle)return refuse(e,5,0);
 BPTR f=slot->handle;record_release(&files,slot,sizeof(*slot));--stats.files;
 BOOL ok=Close(f);if(!ok){SIPTR error=IoErr();return refuse(e,1,error);}return 0;
}
uint64_t sdk_stdout(uint64_t key) {return own(key,NULL)==0?OUTPUT_TOKEN:0;}
uint64_t sdk_stdin(uint64_t key) {return own(key,NULL)==0?INPUT_TOKEN:0;}
/* Whether the standard input is a console and not a file or a pipe: 1 or 0. */
int sdk_stdin_interactive(uint64_t key) {
 if(own(key,NULL))return 0;
 BPTR f=Input();return f && IsInteractive(f);
}
uint64_t sdk_stderr(uint64_t key) {
 /* Only a DOS Process has pr_CES/pr_COS. Never cast an arbitrary Exec task. */
 return own(key,NULL)==0 && owner->tc_Node.ln_Type==NT_PROCESS?ERROR_OUTPUT_TOKEN:0;
}
int64_t sdk_file_io(uint64_t key,uint64_t token,uint8_t *buffer,size_t n,int32_t writing,SdkError *e) {
 if(own(key,e))return -1;
 if(n>65536 || (n && !buffer) || (writing!=0 && writing!=1))return refuse(e,2,0);
 BPTR f;
 if(token==OUTPUT_TOKEN){if(!writing)return refuse(e,5,0);f=Output();if(!f)return refuse(e,1,0);}
 else if(token==INPUT_TOKEN){if(writing)return refuse(e,5,0);f=Input();if(!f)return refuse(e,1,0);}
 else if(token==ERROR_OUTPUT_TOKEN){
  if(!writing || owner->tc_Node.ln_Type!=NT_PROCESS)return refuse(e,5,0);
  /* Process-owned borrowed streams: resolve on each write and never close. */
  struct Process *process=(struct Process *)owner;
  f=process->pr_CES?process->pr_CES:process->pr_COS;
  if(!f)return refuse(e,1,0);
 }
 else{struct FileSlot *slot=(struct FileSlot *)record_find(&files,token,KIND_FILE);if(!slot)return refuse(e,5,0);f=slot->handle;}
 LONG result=writing?Write(f,buffer,(LONG)n):Read(f,buffer,(LONG)n);
 if(result<0){SIPTR error=IoErr();return refuse(e,1,error);}return (int64_t)result;
}
#ifdef AMI_SDK_TESTING
#include "test-stderr-controls.h"
#endif
static struct SignalSlot *signal_find(uint64_t token) {
 int i=index_of(token,KIND_SIGNAL,SIGNAL_SLOTS);
 return i>=0 && signals[i].token==token && !signals[i].port_owned && signals[i].bit>=0?&signals[i]:NULL;
}
uint64_t sdk_signal_new(uint64_t key,SdkError *e) {
 if(own(key,e))return 0;
 size_t i=0;while(i<SIGNAL_SLOTS && signals[i].token)++i;
 /* Exec offers at most 32 signal bits per task; the slot table cannot outgrow them. */
 if(i==SIGNAL_SLOTS){refuse(e,3,SIGNAL_SLOTS);return 0;}uint64_t token=next_token(KIND_SIGNAL,i);if(!token){refuse(e,3,0);return 0;}
 signals[i]=(struct SignalSlot){token,-1,0};
 BYTE bit=AllocSignal(-1);if(bit<0){signals[i]=(struct SignalSlot){0};refuse(e,1,0);return 0;}
 signals[i]=(struct SignalSlot){token,bit,0};++stats.signals;return token;
}
int sdk_signal_drop(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct SignalSlot *slot=signal_find(token);
 if(!slot)return refuse(e,5,0);
 int bit=slot->bit;*slot=(struct SignalSlot){0};--stats.signals;SetSignal(0,1UL<<bit);FreeSignal(bit);return 0;
}
int sdk_signal_post(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct SignalSlot *slot=signal_find(token);
 if(!slot)return refuse(e,5,0);
 Signal(owner,1UL<<slot->bit);return 0;
}
int sdk_signal_wait(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct SignalSlot *slot=signal_find(token);
 if(!slot)return refuse(e,5,0);
 Wait(1UL<<slot->bit);return 0;
}
int sdk_signal_wait_mask(uint64_t key,uint32_t mask,uint32_t *received,SdkError *e) {
 if(own(key,e))return -1;
 if(!mask || !received)return refuse(e,2,0);
 *received=Wait(mask);return 0;
}
static struct PortSlot *port_create(SdkError *e) {
 size_t s=0;while(s<SIGNAL_SLOTS && signals[s].token)++s;
 if(s==SIGNAL_SLOTS){refuse(e,3,SIGNAL_SLOTS);return NULL;}
 struct PortSlot *slot=(struct PortSlot *)record_new(&ports,KIND_PORT,sizeof(*slot),e);if(!slot)return NULL;
 uint64_t sig=next_token(KIND_SIGNAL,s);
 if(!sig){record_release(&ports,slot,sizeof(*slot));refuse(e,3,0);return NULL;}
 slot->signal_slot=(int)s;signals[s]=(struct SignalSlot){sig,-1,1};
 struct MsgPort *port=CreateMsgPort();
 if(!port){signals[s]=(struct SignalSlot){0};record_release(&ports,slot,sizeof(*slot));refuse(e,1,0);return NULL;}
 slot->handle=port;signals[s]=(struct SignalSlot){sig,port->mp_SigBit,1};++stats.ports;++stats.signals;return slot;
}
uint64_t sdk_port_new(uint64_t key,SdkError *e) {
 if(own(key,e))return 0;
 struct PortSlot *slot=port_create(e);return slot?slot->token:0;
}
static struct MessageSlot *message_find(uint64_t token) {return (struct MessageSlot *)record_find(&messages,token,KIND_MESSAGE);}
static struct PortSlot *port_find(uint64_t token) {return (struct PortSlot *)record_find(&ports,token,KIND_PORT);}
static void detach_message(struct MessageSlot *m) {
 if(m->queued){Remove(&m->native.mn_Node);m->queued=0;m->queued_port=0;}
}
static void clear_port(struct PortSlot *slot) {
 uint64_t token=slot->token;struct MsgPort *port=slot->handle;int s=slot->signal_slot;
 for(size_t n=0;n<messages.capacity;n++){
  struct MessageSlot *m=(struct MessageSlot *)messages.items[n];if(!m)continue;
  if(m->queued_port==token){detach_message(m);m->state=0;m->reply_port=0;m->native.mn_ReplyPort=NULL;}
  if(m->reply_port==token){m->reply_port=0;m->native.mn_ReplyPort=NULL;if(m->state==2)m->state=0;}
 }
 record_release(&ports,slot,sizeof(*slot));signals[s]=(struct SignalSlot){0};--stats.ports;--stats.signals;
 SetSignal(0,1UL<<port->mp_SigBit);DeleteMsgPort(port);
}
int sdk_port_drop(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct PortSlot *slot=port_find(token);if(!slot || !slot->handle)return refuse(e,5,0);clear_port(slot);return 0;
}
uint64_t sdk_message_new(uint64_t key,const uint8_t *data,size_t n,SdkError *e) {
 if(own(key,e))return 0;
 if(n>256 || (n && !data)){refuse(e,2,0);return 0;}
 struct MessageSlot *m=(struct MessageSlot *)record_new(&messages,KIND_MESSAGE,sizeof(*m),e);if(!m)return 0;
 m->size=n;m->native.mn_Length=sizeof(m->native)+256;
 for(size_t k=0;k<n;k++)m->payload[k]=data[k];
 ++stats.messages;return m->token;
}
int sdk_message_drop(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct MessageSlot *m=message_find(token);if(!m)return refuse(e,5,0);detach_message(m);record_release(&messages,m,sizeof(*m));--stats.messages;return 0;
}
int sdk_message_copy(uint64_t key,uint64_t token,uint8_t *out,size_t cap,SdkError *e) {
 if(own(key,e))return -1;
 struct MessageSlot *m=message_find(token);if(!m || m->queued)return refuse(e,5,0);
 if(cap<m->size || (m->size && !out))return refuse(e,2,0);
 for(size_t k=0;k<m->size;k++)out[k]=m->payload[k];
 return (int)m->size;
}
int sdk_port_put(uint64_t key,uint64_t port_token,uint64_t message_token,uint64_t reply_token,SdkError *e) {
 if(own(key,e))return -1;
 struct PortSlot *p=port_find(port_token),*r=port_find(reply_token);struct MessageSlot *msg=message_find(message_token);
 if(!p || !r || !msg || msg->state!=0)return refuse(e,5,0);
 msg->reply_port=reply_token;msg->native.mn_ReplyPort=r->handle;msg->queued=1;msg->state=1;msg->queued_port=port_token;PutMsg(p->handle,&msg->native);return 0;
}
int sdk_port_receive(uint64_t key,uint64_t port_token,uint64_t message_token,SdkError *e) {
 if(own(key,e))return -1;
 struct PortSlot *p=port_find(port_token);struct MessageSlot *msg=message_find(message_token);
 if(!p || !msg)return refuse(e,5,0);
 struct MsgPort *port=p->handle;
 struct Node *head=port->mp_MsgList.lh_Head;
 if(head==(struct Node *)&port->mp_MsgList.lh_Tail)return 0;
 if(head!=&msg->native.mn_Node || !msg->queued || msg->queued_port!=port_token)return refuse(e,5,0);
 struct Message *got=GetMsg(port);if(got!=&msg->native)return refuse(e,5,0);
 msg->queued=0;msg->queued_port=0;msg->state=msg->state==1 && msg->reply_port?2:0;return 1;
}
int sdk_message_reply(uint64_t key,uint64_t message_token,SdkError *e) {
 if(own(key,e))return -1;
 struct MessageSlot *msg=message_find(message_token);if(!msg)return refuse(e,5,0);
 struct PortSlot *p=port_find(msg->reply_port);
 if(msg->state!=2 || msg->queued || !p || msg->native.mn_ReplyPort!=p->handle)return refuse(e,5,0);
 msg->queued=1;msg->state=3;msg->queued_port=msg->reply_port;ReplyMsg(&msg->native);return 0;
}

/* The request of serial.device. The pinned ABI-v11 C SDK has no header for it, so it is declared here;
   on ABI-v1 it is checked against the SDK header. */
struct AmiSerialReq {
 struct IOStdReq standard;ULONG control,buffer,extended,baud,break_time,terminators[2];
 UBYTE read_bits,write_bits,stop_bits,flags;UWORD status;
};
#ifndef AMI_RUST_ABI11
#include <devices/serial.h>
_Static_assert(sizeof(struct AmiSerialReq)==sizeof(struct IOExtSer),"serial size");
_Static_assert(offsetof(struct AmiSerialReq,baud)==offsetof(struct IOExtSer,io_Baud),"serial rate");
_Static_assert(offsetof(struct AmiSerialReq,flags)==offsetof(struct IOExtSer,io_SerFlags),"serial flags");
_Static_assert(offsetof(struct AmiSerialReq,status)==offsetof(struct IOExtSer,io_Status),"serial status");
#endif
/* Some devices want their own, longer request already when they are opened. This is the longest one. */
#define IO_OPEN_SIZE sizeof(struct AmiSerialReq)
_Static_assert(IO_OPEN_SIZE>=sizeof(struct timerequest),"open request");
static struct DeviceSlot *device_find(uint64_t token) {return (struct DeviceSlot *)record_find(&devices,token,KIND_DEVICE);}
static struct IoSlot *io_find(uint64_t token) {return (struct IoSlot *)record_find(&requests,token,KIND_REQUEST);}
static void *io_alloc(size_t size) {return AllocMem(size,MEMF_PUBLIC|MEMF_CLEAR);}
uint64_t sdk_device_open(uint64_t key,const uint8_t *name,uint32_t unit,uint32_t flags,SdkError *e) {
 if(own(key,e))return 0;
 if(!byte_name(name)){refuse(e,2,0);return 0;}
 struct DeviceSlot *dev=(struct DeviceSlot *)record_new(&devices,KIND_DEVICE,sizeof(*dev),e);if(!dev)return 0;
 struct PortSlot *port=port_create(e);if(!port){record_release(&devices,dev,sizeof(*dev));return 0;}
 struct IORequest *open=(struct IORequest *)io_alloc(IO_OPEN_SIZE);
 if(!open){clear_port(port);record_release(&devices,dev,sizeof(*dev));refuse(e,1,ERROR_NO_FREE_STORE);return 0;}
 open->io_Message.mn_Node.ln_Type=NT_REPLYMSG;open->io_Message.mn_ReplyPort=port->handle;open->io_Message.mn_Length=IO_OPEN_SIZE;
 BYTE error=OpenDevice((CONST_STRPTR)name,unit,open,flags);
 if(error){FreeMem(open,IO_OPEN_SIZE);clear_port(port);record_release(&devices,dev,sizeof(*dev));refuse(e,1,error);return 0;}
 dev->open=open;dev->size=IO_OPEN_SIZE;dev->port=port->token;++stats.devices;return dev->token;
}
static void device_release(struct DeviceSlot *dev) {
 struct IORequest *open=dev->open;size_t size=dev->size;uint64_t port_token=dev->port;
 record_release(&devices,dev,sizeof(*dev));--stats.devices;
 if(open){CloseDevice(open);FreeMem(open,size);}
 struct PortSlot *port=port_find(port_token);if(port && port->handle)clear_port(port);
}
int sdk_device_close(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct DeviceSlot *dev=device_find(token);if(!dev || !dev->open || dev->requests)return refuse(e,5,0);
 device_release(dev);return 0;
}
/* The device base for a raw library-style call such as ReadEClock; it stays
   valid while the device handle is open. */
void *sdk_device_base(uint64_t key,uint64_t token) {
 if(own(key,NULL))return NULL;
 struct DeviceSlot *dev=device_find(token);
 return dev && dev->open?(void *)dev->open->io_Device:NULL;
}
uint32_t sdk_device_signal_mask(uint64_t key,uint64_t token) {
 if(own(key,NULL))return 0;
 struct DeviceSlot *dev=device_find(token);if(!dev)return 0;
 struct PortSlot *port=port_find(dev->port);return port && port->handle?1UL<<port->handle->mp_SigBit:0;
}
/* The request of clipboard.device. The pinned ABI-v11 C SDK has no header for
   it, so it is declared here; on ABI-v1 it is checked against the SDK header.
   The fields up to io_Offset are those of IOStdReq, and io_ClipID follows
   directly, inside the tail padding of an IOStdReq. */
struct AmiClipReq {
 struct Message message;struct Device *device;struct Unit *unit;
 UWORD command;UBYTE flags;BYTE error;ULONG actual,length;APTR data;ULONG offset;LONG clip_id;
};
_Static_assert(offsetof(struct AmiClipReq,data)==offsetof(struct IOStdReq,io_Data),"clip data");
_Static_assert(offsetof(struct AmiClipReq,offset)==offsetof(struct IOStdReq,io_Offset),"clip offset");
#ifndef AMI_RUST_ABI11
#include <devices/clipboard.h>
_Static_assert(sizeof(struct AmiClipReq)==sizeof(struct IOClipReq),"clip size");
_Static_assert(offsetof(struct AmiClipReq,clip_id)==offsetof(struct IOClipReq,io_ClipID),"clip id");
#endif
static size_t io_request_size(int32_t kind) {
 switch(kind){
  case IO_KIND_STANDARD:return sizeof(struct IOStdReq);
  case IO_KIND_TIMER:return sizeof(struct timerequest);
  case IO_KIND_CLIP:return sizeof(struct AmiClipReq);
  case IO_KIND_SERIAL:return sizeof(struct AmiSerialReq);
  default:return 0;
 }
}
/* Every kind but the timer request starts with an IOStdReq. */
static int io_has_data(const struct IoSlot *slot) {return slot->kind!=IO_KIND_TIMER;}
uint64_t sdk_io_new(uint64_t key,uint64_t device,int32_t kind,size_t capacity,SdkError *e) {
 if(own(key,e))return 0;
 struct DeviceSlot *dev=device_find(device);if(!dev || !dev->open){refuse(e,5,0);return 0;}
 size_t size=io_request_size(kind);
 if(!size || capacity>IO_MAX_DATA || (kind==IO_KIND_TIMER && capacity)){refuse(e,2,0);return 0;}
 struct PortSlot *port=port_find(dev->port);if(!port || !port->handle){refuse(e,5,0);return 0;}
 struct IoSlot *slot=(struct IoSlot *)record_new(&requests,KIND_REQUEST,sizeof(*slot),e);if(!slot)return 0;
 struct IORequest *request=(struct IORequest *)io_alloc(size);
 uint8_t *buffer=capacity && request?(uint8_t *)io_alloc(capacity):NULL;
 if(!request || (capacity && !buffer)){
  if(buffer)FreeMem(buffer,capacity);
  if(request)FreeMem(request,size);
  record_release(&requests,slot,sizeof(*slot));refuse(e,1,ERROR_NO_FREE_STORE);return 0;
 }
 request->io_Message.mn_Node.ln_Type=NT_REPLYMSG;request->io_Message.mn_ReplyPort=port->handle;request->io_Message.mn_Length=size;
 request->io_Device=dev->open->io_Device;request->io_Unit=dev->open->io_Unit;
 slot->device=device;slot->request=request;slot->size=size;slot->buffer=buffer;slot->capacity=capacity;slot->kind=kind;slot->state=IO_IDLE;
 ++dev->requests;++stats.requests;return slot->token;
}
/* Retires the record first, then aborts and reclaims a pending request. */
static void io_release(struct IoSlot *slot) {
 struct IORequest *request=slot->request;size_t size=slot->size,capacity=slot->capacity;uint8_t *buffer=slot->buffer;
 int pending=slot->state==IO_PENDING;struct DeviceSlot *dev=device_find(slot->device);
 record_release(&requests,slot,sizeof(*slot));--stats.requests;if(dev && dev->requests)--dev->requests;
 if(pending){AbortIO(request);WaitIO(request);}
 FreeMem(request,size);if(buffer)FreeMem(buffer,capacity);
}
int sdk_io_drop(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct IoSlot *slot=io_find(token);if(!slot)return refuse(e,5,0);
 io_release(slot);return 0;
}
int sdk_io_prepare(uint64_t key,uint64_t token,uint32_t command,uint32_t flags,size_t length,uint32_t offset,SdkError *e) {
 if(own(key,e))return -1;
 struct IoSlot *slot=io_find(token);if(!slot || slot->state!=IO_IDLE)return refuse(e,5,0);
 if(command>0xffff || flags>0xff || (slot->kind==IO_KIND_TIMER && (length || offset)) || length>slot->capacity)return refuse(e,2,0);
 slot->request->io_Command=(UWORD)command;slot->request->io_Flags=(UBYTE)flags;slot->request->io_Error=0;
 if(io_has_data(slot)){
  struct IOStdReq *standard=(struct IOStdReq *)slot->request;
  standard->io_Data=slot->buffer;standard->io_Length=(ULONG)length;standard->io_Offset=offset;standard->io_Actual=0;
 }
 return 0;
}
int sdk_io_write(uint64_t key,uint64_t token,const uint8_t *data,size_t n,SdkError *e) {
 if(own(key,e))return -1;
 struct IoSlot *slot=io_find(token);if(!slot || slot->state!=IO_IDLE || !io_has_data(slot))return refuse(e,5,0);
 if(n>slot->capacity || (n && !data))return refuse(e,2,0);
 for(size_t k=0;k<n;k++)slot->buffer[k]=data[k];
 return 0;
}
int64_t sdk_io_read(uint64_t key,uint64_t token,uint8_t *out,size_t cap,SdkError *e) {
 if(own(key,e))return -1;
 struct IoSlot *slot=io_find(token);if(!slot || slot->state!=IO_IDLE || !io_has_data(slot))return refuse(e,5,0);
 size_t n=((struct IOStdReq *)slot->request)->io_Actual;if(n>slot->capacity)n=slot->capacity;
 if(cap<n || (n && !out))return refuse(e,2,0);
 for(size_t k=0;k<n;k++)out[k]=slot->buffer[k];
 return (int64_t)n;
}
int sdk_io_set_time(uint64_t key,uint64_t token,uint32_t seconds,uint32_t micros,SdkError *e) {
 if(own(key,e))return -1;
 struct IoSlot *slot=io_find(token);if(!slot || slot->state!=IO_IDLE || slot->kind!=IO_KIND_TIMER)return refuse(e,5,0);
 if(micros>=1000000UL)return refuse(e,2,0);
 struct timerequest *timer=(struct timerequest *)slot->request;timer->tr_time.tv_secs=seconds;timer->tr_time.tv_micro=micros;return 0;
}
int sdk_io_time(uint64_t key,uint64_t token,uint32_t *seconds,uint32_t *micros,SdkError *e) {
 if(own(key,e))return -1;
 struct IoSlot *slot=io_find(token);if(!slot || slot->state!=IO_IDLE || slot->kind!=IO_KIND_TIMER)return refuse(e,5,0);
 if(!seconds || !micros)return refuse(e,2,0);
 struct timerequest *timer=(struct timerequest *)slot->request;*seconds=timer->tr_time.tv_secs;*micros=timer->tr_time.tv_micro;return 0;
}
int sdk_io_result(uint64_t key,uint64_t token,int32_t *device_error,uint32_t *actual,SdkError *e) {
 if(own(key,e))return -1;
 struct IoSlot *slot=io_find(token);if(!slot || slot->state!=IO_IDLE)return refuse(e,5,0);
 if(!device_error || !actual)return refuse(e,2,0);
 *device_error=(int32_t)(BYTE)slot->request->io_Error;
 *actual=io_has_data(slot)?((struct IOStdReq *)slot->request)->io_Actual:0;return 0;
}
/* The clip id clipboard.device left in the request. */
int sdk_io_clip_id(uint64_t key,uint64_t token,int32_t *id,SdkError *e) {
 if(own(key,e))return -1;
 struct IoSlot *slot=io_find(token);if(!slot || slot->state!=IO_IDLE || slot->kind!=IO_KIND_CLIP)return refuse(e,5,0);
 if(!id)return refuse(e,2,0);
 *id=((struct AmiClipReq *)slot->request)->clip_id;return 0;
}
/* The settings that the command SDCMD_SETPARAMS sends. */
int sdk_io_serial_set(uint64_t key,uint64_t token,const SdkSerial *set,SdkError *e) {
 if(own(key,e))return -1;
 struct IoSlot *slot=io_find(token);if(!slot || slot->state!=IO_IDLE || slot->kind!=IO_KIND_SERIAL)return refuse(e,5,0);
 if(!set)return refuse(e,2,0);
 struct AmiSerialReq *request=(struct AmiSerialReq *)slot->request;
 request->control=0x11130000UL;request->buffer=set->buffer;request->extended=0;request->baud=set->baud;request->break_time=set->break_time;
 request->read_bits=request->write_bits=set->data_bits;request->stop_bits=set->stop_bits;request->flags=set->flags;return 0;
}
/* The status that SDCMD_QUERY left in the request. */
int sdk_io_serial_status(uint64_t key,uint64_t token,uint32_t *status,SdkError *e) {
 if(own(key,e))return -1;
 struct IoSlot *slot=io_find(token);if(!slot || slot->state!=IO_IDLE || slot->kind!=IO_KIND_SERIAL)return refuse(e,5,0);
 if(!status)return refuse(e,2,0);
 *status=((struct AmiSerialReq *)slot->request)->status;return 0;
}
int sdk_io_do(uint64_t key,uint64_t token,int32_t *device_error,SdkError *e) {
 if(own(key,e))return -1;
 struct IoSlot *slot=io_find(token);if(!slot || slot->state!=IO_IDLE)return refuse(e,5,0);
 if(!device_error)return refuse(e,2,0);
 *device_error=(int32_t)(BYTE)DoIO(slot->request);return 0;
}
int sdk_io_send(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct IoSlot *slot=io_find(token);if(!slot || slot->state!=IO_IDLE)return refuse(e,5,0);
 slot->state=IO_PENDING;SendIO(slot->request);return 0;
}
int sdk_io_check(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct IoSlot *slot=io_find(token);if(!slot || slot->state!=IO_PENDING)return refuse(e,5,0);
 return CheckIO(slot->request)?1:0;
}
int sdk_io_wait(uint64_t key,uint64_t token,int32_t *device_error,SdkError *e) {
 if(own(key,e))return -1;
 struct IoSlot *slot=io_find(token);if(!slot || slot->state!=IO_PENDING)return refuse(e,5,0);
 if(!device_error)return refuse(e,2,0);
 *device_error=(int32_t)(BYTE)WaitIO(slot->request);slot->state=IO_IDLE;return 0;
}
int sdk_io_abort(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct IoSlot *slot=io_find(token);if(!slot || slot->state!=IO_PENDING)return refuse(e,5,0);
 AbortIO(slot->request);return 0;
}

/* Directory iteration, entry information, create, delete, rename, variables
   and the current directory. Every Lock taken here is released on every path. */
/* ABI-v1 images ship dos64.library, which reports 64-bit sizes and positions
   and falls back to the 32-bit calls for a handler without 64-bit support.
   The pinned ABI-v11 tree has no dos64: those builds use the 32-bit calls and
   refuse what they cannot represent. The library is opened on first use and
   closed with the other native resources. */
#ifndef AMI_RUST_ABI11
struct Library *DOS64Base;
static int dos64_tried;
static int dos64_ready(void) {
 if(!dos64_tried){dos64_tried=1;DOS64Base=OpenLibrary((CONST_STRPTR)"dos64.library",0);}
 return DOS64Base!=NULL;
}
static void dos64_close(void) {
 if(DOS64Base){struct Library *l=DOS64Base;DOS64Base=NULL;CloseLibrary(l);}
 dos64_tried=0;
}
#else
static void dos64_close(void) {}
#endif
/* A file info block, 32-bit or 64-bit; `wide` tells which. */
static void *fib_new(int *wide) {
#ifndef AMI_RUST_ABI11
 if(dos64_ready()){void *fib=AllocDosObject64(DOS64_FIB,NULL);if(fib){*wide=1;return fib;}}
#endif
 *wide=0;return AllocDosObject(DOS_FIB,NULL);
}
static void fib_free(void *fib,int wide) {
#ifndef AMI_RUST_ABI11
 if(wide){FreeDosObject64(DOS64_FIB,fib);return;}
#else
 (void)wide;
#endif
 FreeDosObject(DOS_FIB,fib);
}
static BOOL fib_examine(BPTR lock,void *fib,int wide) {
#ifndef AMI_RUST_ABI11
 if(wide)return Examine64(lock,(struct FileInfoBlock64 *)fib,NULL)?TRUE:FALSE;
#else
 (void)wide;
#endif
 return Examine(lock,(struct FileInfoBlock *)fib);
}
static BOOL fib_next(BPTR lock,void *fib,int wide) {
#ifndef AMI_RUST_ABI11
 if(wide)return ExNext64(lock,(struct FileInfoBlock64 *)fib,NULL)?TRUE:FALSE;
#else
 (void)wide;
#endif
 return ExNext(lock,(struct FileInfoBlock *)fib);
}
static int fib_is_file(const void *fib,int wide) {
#ifndef AMI_RUST_ABI11
 if(wide)return ((const struct FileInfoBlock64 *)fib)->fib_DirEntryType<0;
#else
 (void)wide;
#endif
 return ((const struct FileInfoBlock *)fib)->fib_DirEntryType<0;
}
#define ENTRY_SIZE_LIMIT UINT64_C(0x7fffffff)
static void entry_fill(SdkEntry *out,const void *block,int wide) {
 const UBYTE *name,*comment;LONG dir_type,entry_type,protection;const struct DateStamp *date;uint64_t size;
#ifdef AMI_RUST_ABI11
 (void)wide;
#endif
#ifndef AMI_RUST_ABI11
 if(wide){
  const struct FileInfoBlock64 *fib=(const struct FileInfoBlock64 *)block;
  name=fib->fib_FileName;comment=fib->fib_Comment;dir_type=fib->fib_DirEntryType;entry_type=fib->fib_EntryType;protection=fib->fib_Protection;
  date=&fib->fib_Date;size=(uint64_t)fib->fib_Size;
  out->size_exact=1;
 } else
#endif
 {
  const struct FileInfoBlock *fib=(const struct FileInfoBlock *)block;
  name=fib->fib_FileName;comment=fib->fib_Comment;dir_type=fib->fib_DirEntryType;entry_type=fib->fib_EntryType;protection=fib->fib_Protection;
  date=&fib->fib_Date;size=(uint64_t)(uint32_t)fib->fib_Size;
  /* A 32-bit size at the 2 GiB limit is what a truncated size looks like. */
  out->size_exact=size<ENTRY_SIZE_LIMIT?1:0;
 }
 size_t n=0;while(n<sizeof(out->name)-1 && name[n]){out->name[n]=(uint8_t)name[n];++n;}
 out->name[n]=0;out->name_length=(uint32_t)n;
 n=0;while(n<sizeof(out->comment)-1 && comment[n]){out->comment[n]=(uint8_t)comment[n];++n;}
 out->comment[n]=0;out->comment_length=(uint32_t)n;
 out->entry_type=(int32_t)entry_type;out->directory_type=(int32_t)dir_type;
 out->size=size;out->protection=(uint32_t)protection;
 out->days=(int32_t)date->ds_Days;out->minutes=(int32_t)date->ds_Minute;out->ticks=(int32_t)date->ds_Tick;
}
uint64_t sdk_dir_open(uint64_t key,const uint8_t *path,SdkError *e) {
 if(own(key,e))return 0;
 if(!byte_name(path)){refuse(e,2,0);return 0;}
 struct DirSlot *slot=(struct DirSlot *)record_new(&directories,KIND_DIRECTORY,sizeof(*slot),e);if(!slot)return 0;
 BPTR lock=Lock((CONST_STRPTR)path,SHARED_LOCK);
 if(!lock){SIPTR error=IoErr();record_release(&directories,slot,sizeof(*slot));refuse(e,1,error);return 0;}
 int wide;void *fib=fib_new(&wide);
 if(!fib){UnLock(lock);record_release(&directories,slot,sizeof(*slot));refuse(e,1,ERROR_NO_FREE_STORE);return 0;}
 BOOL examined=fib_examine(lock,fib,wide);
 if(!examined || fib_is_file(fib,wide)){
  SIPTR error=examined?ERROR_OBJECT_WRONG_TYPE:IoErr();
  fib_free(fib,wide);UnLock(lock);record_release(&directories,slot,sizeof(*slot));refuse(e,1,error);return 0;
 }
 slot->lock=lock;slot->fib=fib;slot->wide=wide;++stats.directories;return slot->token;
}
int sdk_dir_next(uint64_t key,uint64_t token,SdkEntry *out,SdkError *e) {
 if(own(key,e))return -1;
 struct DirSlot *slot=(struct DirSlot *)record_find(&directories,token,KIND_DIRECTORY);
 if(!slot || !slot->lock)return refuse(e,5,0);
 if(!out)return refuse(e,2,0);
 if(!fib_next(slot->lock,slot->fib,slot->wide)){SIPTR error=IoErr();if(error==ERROR_NO_MORE_ENTRIES)return 0;return refuse(e,1,error);}
 entry_fill(out,slot->fib,slot->wide);return 1;
}
static void dir_release(struct DirSlot *slot) {
 BPTR lock=slot->lock;void *fib=slot->fib;int wide=slot->wide;
 record_release(&directories,slot,sizeof(*slot));--stats.directories;
 if(fib)fib_free(fib,wide);
 if(lock)UnLock(lock);
}
int sdk_dir_close(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct DirSlot *slot=(struct DirSlot *)record_find(&directories,token,KIND_DIRECTORY);
 if(!slot)return refuse(e,5,0);
 dir_release(slot);return 0;
}
/* Patterns of DOS. A parsed pattern needs up to twice the bytes of its text and two more. */
int sdk_pattern_parse(uint64_t key,const uint8_t *text,uint8_t *out,size_t size,SdkError *e) {
 if(own(key,e))return -1;
 if(!text || !out || !size || size>65536)return refuse(e,2,0);
 LONG wild=ParsePatternNoCase((CONST_STRPTR)text,(STRPTR)out,(LONG)size);
 if(wild<0){SIPTR error=IoErr();return refuse(e,1,error?error:ERROR_BAD_TEMPLATE);}
 return wild!=0;
}
int sdk_pattern_match(uint64_t key,const uint8_t *pattern,const uint8_t *name,SdkError *e) {
 if(own(key,e))return -1;
 if(!pattern || !name)return refuse(e,2,0);
 SetIoErr(0);
 if(MatchPatternNoCase((CONST_STRPTR)pattern,(CONST_STRPTR)name))return 1;
 SIPTR error=IoErr();return error?refuse(e,1,error):0;
}
#define MATCH_NAME_MAX 1024
uint64_t sdk_match_open(uint64_t key,const uint8_t *pattern,SdkError *e) {
 if(own(key,e))return 0;
 if(!byte_name(pattern)){refuse(e,2,0);return 0;}
 struct MatchSlot *slot=(struct MatchSlot *)record_new(&matches,KIND_MATCH,sizeof(*slot),e);if(!slot)return 0;
 slot->anchor=(struct AnchorPath *)AllocVec(sizeof(struct AnchorPath)+MATCH_NAME_MAX,MEMF_CLEAR);
 if(!slot->anchor){record_release(&matches,slot,sizeof(*slot));refuse(e,1,ERROR_NO_FREE_STORE);return 0;}
 slot->anchor->ap_Strlen=MATCH_NAME_MAX;
 strcpy(slot->pattern,(const char *)pattern);return slot->token;
}
/* The next entry: 1, 0 when there is none left. The name with its directory goes to path. A
   directory is entered when sdk_match_enter() was called for it; DOS reports it a second time when
   it leaves it, which is not passed on. */
int sdk_match_next(uint64_t key,uint64_t token,SdkEntry *out,uint8_t *path,size_t size,SdkError *e) {
 if(own(key,e))return -1;
 struct MatchSlot *slot=(struct MatchSlot *)record_find(&matches,token,KIND_MATCH);
 if(!slot)return refuse(e,5,0);
 if(!out || !path || !size)return refuse(e,2,0);
 struct AnchorPath *anchor=slot->anchor;
 if(slot->started<0)return 0;
 for(;;){
  LONG error=slot->started?MatchNext(anchor):MatchFirst((CONST_STRPTR)slot->pattern,anchor);
  slot->started=1;anchor->ap_Flags&=~APF_DODIR;
  if(error){slot->started=-1;MatchEnd(anchor);return error==ERROR_NO_MORE_ENTRIES?0:refuse(e,1,error);}
  if(!(anchor->ap_Flags&APF_DIDDIR))break;
  anchor->ap_Flags&=~APF_DIDDIR;
 }
 size_t n=strlen((const char *)anchor->ap_Buf);
 if(n>=size)return refuse(e,3,(int64_t)size);
 memcpy(path,anchor->ap_Buf,n+1);entry_fill(out,&anchor->ap_Info,0);return 1;
}
/* Makes the next step go into the directory that was returned last. */
int sdk_match_enter(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct MatchSlot *slot=(struct MatchSlot *)record_find(&matches,token,KIND_MATCH);
 if(!slot || slot->started!=1 || slot->anchor->ap_Info.fib_DirEntryType<0)return refuse(e,5,0);
 slot->anchor->ap_Flags|=APF_DODIR;return 0;
}
static void match_release(struct MatchSlot *slot) {
 struct AnchorPath *anchor=slot->anchor;int open=slot->started>0;
 record_release(&matches,slot,sizeof(*slot));
 if(open)MatchEnd(anchor);
 FreeVec(anchor);
}
int sdk_match_close(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct MatchSlot *slot=(struct MatchSlot *)record_find(&matches,token,KIND_MATCH);
 if(!slot)return refuse(e,5,0);
 match_release(slot);return 0;
}
int sdk_entry_info(uint64_t key,const uint8_t *path,SdkEntry *out,SdkError *e) {
 if(own(key,e))return -1;
 if(!byte_name(path) || !out)return refuse(e,2,0);
 BPTR lock=Lock((CONST_STRPTR)path,SHARED_LOCK);if(!lock)return refuse(e,1,IoErr());
 int wide;void *fib=fib_new(&wide);
 if(!fib){UnLock(lock);return refuse(e,1,ERROR_NO_FREE_STORE);}
 int result=0;
 if(fib_examine(lock,fib,wide))entry_fill(out,fib,wide);else result=refuse(e,1,IoErr());
 fib_free(fib,wide);UnLock(lock);return result;
}
/* File positions and sizes. Offsets are 64-bit; without dos64.library the
   32-bit calls refuse an offset, position or size they cannot represent
   rather than wrapping it. */
static struct FileSlot *file_slot(uint64_t token) {
 struct FileSlot *slot=(struct FileSlot *)record_find(&files,token,KIND_FILE);
 return slot && slot->handle?slot:NULL;
}
/* The 32-bit Seek reports an error as a negative value, so a position at or
   above 2 GiB looks like one; DOS sets IoErr only for a real failure. */
static int seek_refusal(SdkError *e) {
 SIPTR error=IoErr();
 return error?refuse(e,1,error):refuse(e,3,INT32_MAX);
}
int sdk_file_seek(uint64_t key,uint64_t token,int32_t whence,int64_t offset,uint64_t *position,SdkError *e) {
 if(own(key,e))return -1;
 struct FileSlot *slot=file_slot(token);if(!slot)return refuse(e,5,0);
 if(whence<0 || whence>2 || !position)return refuse(e,2,0);
 if(whence==0 && offset<0)return refuse(e,2,0);
 LONG mode=whence==0?OFFSET_BEGINNING:whence==1?OFFSET_CURRENT:OFFSET_END;
#ifndef AMI_RUST_ABI11
 if(dos64_ready()){
  if(Seek64(slot->handle,mode,(QUAD)offset)<0)return refuse(e,1,IoErr());
  QUAD now=GetFilePosition64(slot->handle);if(now<0)return refuse(e,1,IoErr());
  *position=(uint64_t)now;return 0;
 }
#endif
 if(offset>INT32_MAX || offset<INT32_MIN)return refuse(e,3,INT32_MAX);
 SetIoErr(0);
 if(Seek(slot->handle,(LONG)offset,mode)<0)return seek_refusal(e);
 LONG now=Seek(slot->handle,0,OFFSET_CURRENT);if(now<0)return seek_refusal(e);
 *position=(uint64_t)now;return 0;
}
int sdk_file_position(uint64_t key,uint64_t token,uint64_t *position,SdkError *e) {
 if(own(key,e))return -1;
 struct FileSlot *slot=file_slot(token);if(!slot)return refuse(e,5,0);
 if(!position)return refuse(e,2,0);
#ifndef AMI_RUST_ABI11
 if(dos64_ready()){QUAD now=GetFilePosition64(slot->handle);if(now<0)return refuse(e,1,IoErr());*position=(uint64_t)now;return 0;}
#endif
 SetIoErr(0);
 LONG now=Seek(slot->handle,0,OFFSET_CURRENT);if(now<0)return seek_refusal(e);
 *position=(uint64_t)now;return 0;
}
int sdk_file_size(uint64_t key,uint64_t token,uint64_t *size,SdkError *e) {
 if(own(key,e))return -1;
 struct FileSlot *slot=file_slot(token);if(!slot)return refuse(e,5,0);
 if(!size)return refuse(e,2,0);
#ifndef AMI_RUST_ABI11
 if(dos64_ready()){QUAD n=GetFileSize64(slot->handle);if(n<0)return refuse(e,1,IoErr());*size=(uint64_t)n;return 0;}
#endif
 struct FileInfoBlock *fib=(struct FileInfoBlock *)AllocDosObject(DOS_FIB,NULL);
 if(!fib)return refuse(e,1,ERROR_NO_FREE_STORE);
 int result=0;
 if(!ExamineFH(slot->handle,fib))result=refuse(e,1,IoErr());
 else if((uint64_t)(uint32_t)fib->fib_Size>=ENTRY_SIZE_LIMIT)result=refuse(e,3,INT32_MAX);
 else *size=(uint64_t)(uint32_t)fib->fib_Size;
 FreeDosObject(DOS_FIB,fib);return result;
}
int sdk_make_dir(uint64_t key,const uint8_t *path,SdkError *e) {
 if(own(key,e))return -1;
 if(!byte_name(path))return refuse(e,2,0);
 BPTR lock=CreateDir((CONST_STRPTR)path);if(!lock)return refuse(e,1,IoErr());
 UnLock(lock);return 0;
}
int sdk_delete(uint64_t key,const uint8_t *path,SdkError *e) {
 if(own(key,e))return -1;
 if(!byte_name(path))return refuse(e,2,0);
 if(!DeleteFile((CONST_STRPTR)path))return refuse(e,1,IoErr());
 return 0;
}
int sdk_rename(uint64_t key,const uint8_t *from,const uint8_t *to,SdkError *e) {
 if(own(key,e))return -1;
 if(!byte_name(from) || !byte_name(to))return refuse(e,2,0);
 if(!Rename((CONST_STRPTR)from,(CONST_STRPTR)to))return refuse(e,1,IoErr());
 return 0;
}
int sdk_set_protection(uint64_t key,const uint8_t *path,uint32_t bits,SdkError *e) {
 if(own(key,e))return -1;
 if(!byte_name(path))return refuse(e,2,0);
 if(!SetProtection((CONST_STRPTR)path,bits))return refuse(e,1,IoErr());
 return 0;
}
/* fib_Comment holds 79 bytes and a NUL. */
int sdk_set_comment(uint64_t key,const uint8_t *path,const uint8_t *comment,SdkError *e) {
 if(own(key,e))return -1;
 if(!byte_name(path) || !comment)return refuse(e,2,0);
 size_t n=0;while(n<80 && comment[n])++n;
 if(n==80)return refuse(e,3,79);
 if(!SetComment((CONST_STRPTR)path,(CONST_STRPTR)comment))return refuse(e,1,IoErr());
 return 0;
}
int sdk_set_modified(uint64_t key,const uint8_t *path,int32_t days,int32_t minutes,int32_t ticks,SdkError *e) {
 if(own(key,e))return -1;
 if(!byte_name(path) || days<0 || minutes<0 || minutes>=1440 || ticks<0 || ticks>=60*TICKS_PER_SECOND)return refuse(e,2,0);
 struct DateStamp date;date.ds_Days=days;date.ds_Minute=minutes;date.ds_Tick=ticks;
 if(!SetFileDate((CONST_STRPTR)path,&date))return refuse(e,1,IoErr());
 return 0;
}
/* The size of the volume that holds path. dos64.library counts the blocks in 64 bits, Info() in 32. */
int sdk_volume_info(uint64_t key,const uint8_t *path,SdkVolume *out,SdkError *e) {
 if(own(key,e))return -1;
 if(!byte_name(path) || !out)return refuse(e,2,0);
 BPTR lock=Lock((CONST_STRPTR)path,SHARED_LOCK);if(!lock)return refuse(e,1,IoErr());
 int result=0;
#ifndef AMI_RUST_ABI11
 if(dos64_ready()){
  struct InfoData64 *info=(struct InfoData64 *)AllocDosObject64(DOS64_INFODATA,NULL);
  if(!info)result=refuse(e,1,ERROR_NO_FREE_STORE);
  else{
   if(!Info64(lock,info))result=refuse(e,1,IoErr());
   else{out->blocks=info->id_NumBlocks64;out->blocks_used=info->id_NumBlocksUsed64;out->bytes_per_block=(uint32_t)info->id_BytesPerBlock;out->state=info->id_DiskState;out->disk_type=info->id_DiskType;}
   FreeDosObject64(DOS64_INFODATA,info);
  }
  UnLock(lock);return result;
 }
#endif
 struct InfoData *info=(struct InfoData *)AllocVec(sizeof(*info),MEMF_PUBLIC|MEMF_CLEAR);
 if(!info)result=refuse(e,1,ERROR_NO_FREE_STORE);
 else{
  if(!Info(lock,info))result=refuse(e,1,IoErr());
  else{out->blocks=(uint32_t)info->id_NumBlocks;out->blocks_used=(uint32_t)info->id_NumBlocksUsed;out->bytes_per_block=(uint32_t)info->id_BytesPerBlock;out->state=info->id_DiskState;out->disk_type=info->id_DiskType;}
  FreeVec(info);
 }
 UnLock(lock);return result;
}
/* Asks the file system of path to write what it still holds in memory. The lock keeps the volume in
   place meanwhile. */
int sdk_volume_flush(uint64_t key,const uint8_t *path,SdkError *e) {
 if(own(key,e))return -1;
 if(!byte_name(path))return refuse(e,2,0);
 BPTR lock=Lock((CONST_STRPTR)path,SHARED_LOCK);if(!lock)return refuse(e,1,IoErr());
 int result=0;
 if(!DoPkt(((struct FileLock *)BADDR(lock))->fl_Task,ACTION_FLUSH,0,0,0,0,0))result=refuse(e,1,IoErr());
 UnLock(lock);return result;
}
/* File notification. The file system sets a signal of the owner task; no message is
   involved, so nothing is left to answer when a watch ends. */
static void watch_release(struct WatchSlot *slot) {
 int s=slot->signal_slot,bit=signals[s].bit;
 EndNotify(&slot->request);
 record_release(&watches,slot,sizeof(*slot));signals[s]=(struct SignalSlot){0};--stats.signals;
 SetSignal(0,1UL<<bit);FreeSignal(bit);
}
uint64_t sdk_watch_new(uint64_t key,const uint8_t *path,uint32_t *mask,SdkError *e) {
 if(own(key,e))return 0;
 if(!byte_name(path) || !mask){refuse(e,2,0);return 0;}
 size_t s=0;while(s<SIGNAL_SLOTS && signals[s].token)++s;
 if(s==SIGNAL_SLOTS){refuse(e,3,SIGNAL_SLOTS);return 0;}
 struct WatchSlot *slot=(struct WatchSlot *)record_new(&watches,KIND_WATCH,sizeof(*slot),e);if(!slot)return 0;
 uint64_t sig=next_token(KIND_SIGNAL,s);
 BYTE bit=sig?AllocSignal(-1):-1;
 if(bit<0){record_release(&watches,slot,sizeof(*slot));refuse(e,sig?1:3,0);return 0;}
 /* The file system keeps the request and its name until the watch ends. */
 strcpy(slot->name,(const char *)path);
 slot->signal_slot=(int)s;
 slot->request.nr_Name=(STRPTR)slot->name;
 slot->request.nr_Flags=NRF_SEND_SIGNAL;
 slot->request.nr_stuff.nr_Signal.nr_Task=owner;
 slot->request.nr_stuff.nr_Signal.nr_SignalNum=(UBYTE)bit;
 if(!StartNotify(&slot->request)){
  SIPTR error=IoErr();
  record_release(&watches,slot,sizeof(*slot));FreeSignal(bit);refuse(e,1,error);return 0;
 }
 signals[s]=(struct SignalSlot){sig,bit,1};++stats.signals;
 *mask=1UL<<bit;return slot->token;
}
/* 1 if the object changed since the last call, 0 if not. */
int sdk_watch_changed(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct WatchSlot *slot=(struct WatchSlot *)record_find(&watches,token,KIND_WATCH);
 if(!slot)return refuse(e,5,0);
 ULONG mask=1UL<<signals[slot->signal_slot].bit;
 return (SetSignal(0,mask)&mask)!=0;
}
int sdk_watch_end(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct WatchSlot *slot=(struct WatchSlot *)record_find(&watches,token,KIND_WATCH);
 if(!slot)return refuse(e,5,0);
 watch_release(slot);return 0;
}

/* Runs a program to its end with sdk_proc_run. A stream without a name is the one of this program. */
int sdk_program_run(uint64_t key,const uint8_t *path,const uint8_t *args,size_t length,const uint8_t *in,
                    const uint8_t *out,const uint8_t *err,int32_t *rc,SdkError *e) {
 if(own(key,e))return -1;
 if(!byte_name(path) || !*path || !rc || (!args && length) || (in && !byte_name(in)) || (out && !byte_name(out)) ||
  (err && !byte_name(err)))return refuse(e,2,0);
 if(length>SDK_PROGRAM_ARGUMENTS_MAX)return refuse(e,3,0);
 /* DOS reads the arguments up to the line feed. */
 for(size_t i=0;i<length;i++)if(!args[i] || args[i]=='\n')return refuse(e,2,0);
 char *line=(char *)AllocVec(length+2,MEMF_ANY);
 if(!line)return refuse(e,1,ERROR_NO_FREE_STORE);
 if(length)memcpy(line,args,length);
 line[length]='\n';line[length+1]=0;
 /* What this program wrote comes before what the other one writes. */
 if(main_streams[1])Flush(main_streams[1]);
 if(main_streams[2])Flush(main_streams[2]);
 long error=sdk_proc_run((const char *)path,line,(const char *)in,(const char *)out,(const char *)err,
  (uintptr_t)main_streams[0],(uintptr_t)main_streams[1],(uintptr_t)main_streams[2],rc);
 FreeVec(line);
 return error?refuse(e,1,error):0;
}
/* Restarts the machine, cold if the system can. Returns only when it cannot. ABI-v11 has no
   SD_ACTION_REBOOT, which makes this choice itself. */
int sdk_restart(uint64_t key,SdkError *e) {
 if(own(key,e))return -1;
#ifdef SD_ACTION_REBOOT
 ShutdownA(SD_ACTION_REBOOT);
#else
 ShutdownA(SD_ACTION_COLDREBOOT);
 ColdReboot();
#endif
 return refuse(e,1,ERROR_ACTION_NOT_KNOWN);
}

/* Assigns. AssignLock() and AssignAdd() keep the lock if they succeed. */
static struct DosList *assign_find(const uint8_t *name) {
 return FindDosEntry(LockDosList(LDF_ASSIGNS|LDF_READ),(CONST_STRPTR)name,LDF_ASSIGNS);
}
static void assign_unlock(void) {UnLockDosList(LDF_ASSIGNS|LDF_READ);}
int sdk_assign_change(uint64_t key,int32_t action,const uint8_t *name,const uint8_t *target,SdkError *e) {
 if(own(key,e))return -1;
 if(!byte_name(name) || !*name)return refuse(e,2,0);
 if(action==SDK_ASSIGN_REMOVE){
  /* AssignLock() without a lock succeeds for a name that does not exist. */
  int found=assign_find(name)!=NULL;assign_unlock();
  if(!found)return refuse(e,1,ERROR_OBJECT_NOT_FOUND);
  return AssignLock((CONST_STRPTR)name,BNULL)?0:refuse(e,1,IoErr());
 }
 if(!byte_name(target))return refuse(e,2,0);
 if(action==SDK_ASSIGN_LATE || action==SDK_ASSIGN_PATH){
  /* AROS copies one byte more than the string has. */
  char path[130]={0};strcpy(path,(const char *)target);
  BOOL done=action==SDK_ASSIGN_LATE?AssignLate((CONST_STRPTR)name,(CONST_STRPTR)path):AssignPath((CONST_STRPTR)name,(CONST_STRPTR)path);
  return done?0:refuse(e,1,IoErr());
 }
 if(action!=SDK_ASSIGN_SET && action!=SDK_ASSIGN_ADD && action!=SDK_ASSIGN_REMOVE_ONE)return refuse(e,2,0);
 BPTR lock=Lock((CONST_STRPTR)target,SHARED_LOCK);
 if(!lock)return refuse(e,1,IoErr());
 if(action==SDK_ASSIGN_REMOVE_ONE){
  BOOL done=RemAssignList((CONST_STRPTR)name,lock);
  UnLock(lock);return done?0:refuse(e,1,ERROR_OBJECT_NOT_FOUND);
 }
 BOOL done=action==SDK_ASSIGN_SET?AssignLock((CONST_STRPTR)name,lock):AssignAdd((CONST_STRPTR)name,lock);
 if(done){
#ifdef AMI_SDK_TESTING
  test_lock_given(lock);
#endif
  return 0;
 }
 SIPTR error=IoErr();UnLock(lock);return refuse(e,1,error);
}
/* 1 and the assign with this number, or 0 after the last one. */
int sdk_assign_at(uint64_t key,size_t index,SdkAssign *out,SdkError *e) {
 if(own(key,e))return -1;
 if(!out)return refuse(e,2,0);
 struct DosList *entry=LockDosList(LDF_ASSIGNS|LDF_READ);
 do entry=NextDosEntry(entry,LDF_ASSIGNS);while(entry && index--);
 if(entry){
  size_t length=strlen((const char *)AROS_BSTR_ADDR(entry->dol_Name));if(length>sizeof(out->name))length=sizeof(out->name);
  memset(out,0,sizeof(*out));
  memcpy(out->name,AROS_BSTR_ADDR(entry->dol_Name),length);out->name_length=(uint32_t)length;
  out->kind=entry->dol_Type==DLT_LATE?SDK_ASSIGN_LATE:entry->dol_Type==DLT_NONBINDING?SDK_ASSIGN_PATH:SDK_ASSIGN_SET;
 }
 assign_unlock();return entry!=NULL;
}
/* Length of the path that directory `index` of the assign has, or 0 after the last one. */
int64_t sdk_assign_target(uint64_t key,const uint8_t *name,size_t index,uint8_t *out,size_t cap,SdkError *e) {
 if(own(key,e))return -1;
 if(!byte_name(name) || !*name || !out || cap>0x7fffffff)return refuse(e,2,0);
 struct DosList *entry=assign_find(name);
 if(!entry){assign_unlock();return refuse(e,1,ERROR_OBJECT_NOT_FOUND);}
 if(entry->dol_Type!=DLT_DIRECTORY){
  /* Looking up a late assign would bind it. */
  const char *path=(const char *)entry->dol_misc.dol_assign.dol_AssignName;
  size_t length=path?strlen(path):0;int fits=length<cap;
  if(!index && fits)memcpy(out,path?path:"",length+1);
  assign_unlock();
  if(index)return 0;
  return fits?(int64_t)length:refuse(e,1,ERROR_LINE_TOO_LONG);
 }
 assign_unlock();
 /* The locks are read without the list locked, because a file system may need it. */
 char full[130];size_t end=strlen((const char *)name);
 memcpy(full,name,end);full[end]=':';full[end+1]=0;
 struct DevProc *place=GetDeviceProc((CONST_STRPTR)full,NULL);
 while(place && index--)place=GetDeviceProc((CONST_STRPTR)full,place);
 if(!place){SIPTR error=IoErr();return error==ERROR_NO_MORE_ENTRIES?0:refuse(e,1,error);}
 BOOL done=NameFromLock(place->dvp_Lock,(STRPTR)out,(LONG)cap);SIPTR error=IoErr();
 if(!error)error=ERROR_LINE_TOO_LONG; /* ABI-v11 loses the code. */
 FreeDeviceProc(place);
 return done?(int64_t)strlen((const char *)out):refuse(e,1,error);
}

int64_t sdk_cwd_get(uint64_t key,uint8_t *out,size_t cap,SdkError *e) {
 if(own(key,e))return -1;
 if(!out || cap<2 || cap>4096)return refuse(e,2,0);
 BPTR here=CurrentDir(BNULL);CurrentDir(here);
 if(!here)return refuse(e,1,ERROR_OBJECT_NOT_FOUND);
 if(!NameFromLock(here,(STRPTR)out,(LONG)cap))return refuse(e,1,IoErr());
 size_t n=0;while(n<cap && out[n])++n;return (int64_t)n;
}
int sdk_cwd_set(uint64_t key,const uint8_t *path,SdkError *e) {
 if(own(key,e))return -1;
 if(!byte_name(path))return refuse(e,2,0);
 BPTR lock=Lock((CONST_STRPTR)path,SHARED_LOCK);if(!lock)return refuse(e,1,IoErr());
 struct FileInfoBlock *fib=(struct FileInfoBlock *)AllocDosObject(DOS_FIB,NULL);
 if(!fib){UnLock(lock);return refuse(e,1,ERROR_NO_FREE_STORE);}
 BOOL examined=Examine(lock,fib);int directory=examined && fib->fib_DirEntryType>=0;SIPTR error=directory?0:examined?ERROR_OBJECT_WRONG_TYPE:IoErr();
 FreeDosObject(DOS_FIB,fib);
 if(!directory){UnLock(lock);return refuse(e,1,error);}
 BPTR previous=CurrentDir(lock);
 if(cwd_owned)UnLock(previous);else cwd_original=previous;
 cwd_owned=lock;return 0;
}
static void cwd_restore(void) {
 if(cwd_owned){BPTR lock=cwd_owned;cwd_owned=BNULL;CurrentDir(cwd_original);cwd_original=BNULL;UnLock(lock);}
}
static LONG var_flags(int32_t scope) {return scope==1?GVF_LOCAL_ONLY:scope==2?GVF_GLOBAL_ONLY:0;}
int64_t sdk_var_get(uint64_t key,const uint8_t *name,uint8_t *out,size_t cap,int32_t scope,SdkError *e) {
 if(own(key,e))return -1;
 if(!byte_name(name) || !out || cap<2 || cap>4096 || scope<0 || scope>2)return refuse(e,2,0);
 SetIoErr(0);
 LONG n=GetVar((CONST_STRPTR)name,(STRPTR)out,(LONG)cap,var_flags(scope)|GVF_BINARY_VAR);
 if(n<0)return refuse(e,1,IoErr());
 /* On success IoErr holds the variable's full length: a longer value was cut. */
 if((SIPTR)IoErr()>(SIPTR)n)return refuse(e,1,303);
 return (int64_t)n;
}
int sdk_var_set(uint64_t key,const uint8_t *name,const uint8_t *value,size_t length,int32_t scope,SdkError *e) {
 if(own(key,e))return -1;
 if(!byte_name(name) || (length && !value) || length>4096 || scope<0 || scope>2)return refuse(e,2,0);
 for(size_t i=0;i<length;i++)if(!value[i])return refuse(e,2,0);
 static const uint8_t empty[1]={0};
 if(!SetVar((CONST_STRPTR)name,(CONST_STRPTR)(length?value:empty),(LONG)length,(LONG)(LV_VAR|var_flags(scope)|GVF_BINARY_VAR)))return refuse(e,1,IoErr());
 return 0;
}
int sdk_var_delete(uint64_t key,const uint8_t *name,int32_t scope,SdkError *e) {
 if(own(key,e))return -1;
 if(!byte_name(name) || scope<0 || scope>2)return refuse(e,2,0);
 if(!DeleteVar((CONST_STRPTR)name,(ULONG)var_flags(scope)))return refuse(e,1,IoErr());
 return 0;
}

#ifdef AMI_SDK_TESTING
/* Qualification oracle: runs the real dos.library ReadArgs on a prepared
   line and serialises the filled array, one record per item separated by '|':
   '-' absent, 's' switch, 't=<text>', 'n=<number>', 'm=<a>,<b>' or 'mn=<1>,<2>'.
   Returns the length written, or -1 when ReadArgs refuses the line. */
static size_t oracle_put(uint8_t *out,size_t cap,size_t at,const char *text,size_t length) {
 for(size_t i=0;i<length && at<cap;i++)out[at++]=(uint8_t)text[i];
 return at;
}
static size_t oracle_number(uint8_t *out,size_t cap,size_t at,LONG value) {
 char digits[16];size_t n=0;unsigned long magnitude=value<0?(unsigned long)(-(long)value):(unsigned long)value;
 do{digits[n++]=(char)('0'+magnitude%10);magnitude/=10;}while(magnitude);
 if(value<0)at=oracle_put(out,cap,at,"-",1);
 while(n)at=oracle_put(out,cap,at,&digits[--n],1);
 return at;
}
int64_t sdk_test_readargs(const uint8_t *tmpl,const uint8_t *line,size_t line_length,const uint8_t *kinds,size_t count,uint8_t *out,size_t cap) {
 if(!tmpl || !line || !kinds || !out || count>32 || line_length>4096)return -2;
 SIPTR array[32];for(size_t i=0;i<32;i++)array[i]=0;
 struct RDArgs *rd=(struct RDArgs *)AllocDosObject(DOS_RDARGS,NULL);if(!rd)return -2;
 rd->RDA_Source.CS_Buffer=(STRPTR)line;rd->RDA_Source.CS_Length=(LONG)line_length;rd->RDA_Source.CS_CurChr=0;
 rd->RDA_Flags|=RDAF_NOPROMPT;
 struct RDArgs *result=ReadArgs((CONST_STRPTR)tmpl,array,rd);
 if(!result){FreeDosObject(DOS_RDARGS,rd);return -1;}
 size_t at=0;
 for(size_t i=0;i<count;i++){
  if(i)at=oracle_put(out,cap,at,"|",1);
  switch(kinds[i]){
  case 0:case 5:
   if(!array[i])at=oracle_put(out,cap,at,"-",1);
   else{const char *t=(const char *)array[i];at=oracle_put(out,cap,at,"t=",2);at=oracle_put(out,cap,at,t,strlen(t));}
   break;
  case 1:at=oracle_put(out,cap,at,array[i]?"s":"-",1);break;
  case 2:
   if(!array[i])at=oracle_put(out,cap,at,"-",1);
   else{at=oracle_put(out,cap,at,"n=",2);at=oracle_number(out,cap,at,*(LONG *)array[i]);}
   break;
  case 3:case 4:
   if(!array[i])at=oracle_put(out,cap,at,"-",1);
   else{
    at=oracle_put(out,cap,at,kinds[i]==3?"m=":"mn=",kinds[i]==3?2:3);
    for(size_t k=0;((SIPTR *)array[i])[k];k++){
     if(k)at=oracle_put(out,cap,at,",",1);
     if(kinds[i]==3){const char *t=(const char *)((SIPTR *)array[i])[k];at=oracle_put(out,cap,at,t,strlen(t));}
     else at=oracle_number(out,cap,at,*(LONG *)((SIPTR *)array[i])[k]);
    }
   }
   break;
  }
 }
 FreeArgs(result);FreeDosObject(DOS_RDARGS,rd);
 return at>=cap?-2:(int64_t)at;
}
#endif

/* Graphics objects. Drawing is done by the generated library calls; the
   bridge owns the RastPort memory and the fill buffers, and tracks bitmaps. */
uint64_t sdk_gfx_rastport_new(uint64_t key,SdkError *e) {
 if(own(key,e))return 0;
 struct RastSlot *slot=(struct RastSlot *)record_new(&rastports,KIND_RASTPORT,sizeof(*slot),e);if(!slot)return 0;
 slot->rp=(struct RastPort *)AllocMem(sizeof(struct RastPort),MEMF_PUBLIC|MEMF_CLEAR);
 if(!slot->rp){record_release(&rastports,slot,sizeof(*slot));refuse(e,1,ERROR_NO_FREE_STORE);return 0;}
 ++stats.rastports;return slot->token;
}
static struct RastSlot *rast_find(uint64_t token) {return (struct RastSlot *)record_find(&rastports,token,KIND_RASTPORT);}
void *sdk_gfx_rastport_ptr(uint64_t key,uint64_t token) {
 if(own(key,NULL))return NULL;
 struct RastSlot *slot=rast_find(token);return slot?slot->rp:NULL;
}
int sdk_gfx_rastport_set_bitmap(uint64_t key,uint64_t token,void *bitmap,SdkError *e) {
 if(own(key,e))return -1;
 struct RastSlot *slot=rast_find(token);if(!slot)return refuse(e,5,0);
 slot->rp->BitMap=(struct BitMap *)bitmap;return 0;
}
/* Allocates the buffers an area fill needs; the Rust side then calls the
   InitArea and InitTmpRas vectors on them and attaches them. */
int sdk_gfx_area_prepare(uint64_t key,uint64_t token,int32_t max_vectors,int32_t width,int32_t height,SdkError *e) {
 if(own(key,e))return -1;
 struct RastSlot *slot=rast_find(token);if(!slot || slot->area)return refuse(e,5,0);
 if(max_vectors<3 || max_vectors>GFX_MAX_AREA_VECTORS || width<1 || height<1 || width>32767 || height>32767)return refuse(e,2,0);
 size_t vectors=(size_t)max_vectors*5,raster=(size_t)RASSIZE(width,height);
 struct AreaInfo *area=(struct AreaInfo *)AllocMem(sizeof(struct AreaInfo),MEMF_PUBLIC|MEMF_CLEAR);
 void *buffer=AllocMem(vectors,MEMF_PUBLIC|MEMF_CLEAR);
 struct TmpRas *tmpras=(struct TmpRas *)AllocMem(sizeof(struct TmpRas),MEMF_PUBLIC|MEMF_CLEAR);
 void *plane=AllocMem(raster,MEMF_PUBLIC|MEMF_CLEAR);
 if(!area || !buffer || !tmpras || !plane){
  if(plane)FreeMem(plane,raster);
  if(tmpras)FreeMem(tmpras,sizeof(struct TmpRas));
  if(buffer)FreeMem(buffer,vectors);
  if(area)FreeMem(area,sizeof(struct AreaInfo));
  return refuse(e,1,ERROR_NO_FREE_STORE);
 }
 slot->area=area;slot->vectors=buffer;slot->vectors_size=vectors;slot->tmpras=tmpras;slot->raster=plane;slot->raster_size=raster;
 return 0;
}
/* which: 0 AreaInfo, 1 vector buffer, 2 TmpRas, 3 raster */
void *sdk_gfx_area_ptr(uint64_t key,uint64_t token,int32_t which) {
 if(own(key,NULL))return NULL;
 struct RastSlot *slot=rast_find(token);if(!slot)return NULL;
 switch(which){case 0:return slot->area;case 1:return slot->vectors;case 2:return slot->tmpras;case 3:return slot->raster;default:return NULL;}
}
size_t sdk_gfx_area_size(uint64_t key,uint64_t token,int32_t which) {
 if(own(key,NULL))return 0;
 struct RastSlot *slot=rast_find(token);if(!slot)return 0;
 return which==1?slot->vectors_size:which==3?slot->raster_size:0;
}
int sdk_gfx_area_attach(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct RastSlot *slot=rast_find(token);if(!slot || !slot->area)return refuse(e,5,0);
 slot->rp->AreaInfo=slot->area;slot->rp->TmpRas=slot->tmpras;slot->attached=1;return 0;
}
static void rast_release(struct RastSlot *slot) {
 struct RastPort *rp=slot->rp;struct AreaInfo *area=slot->area;void *vectors=slot->vectors;struct TmpRas *tmpras=slot->tmpras;void *raster=slot->raster;
 size_t vectors_size=slot->vectors_size,raster_size=slot->raster_size;
 record_release(&rastports,slot,sizeof(*slot));--stats.rastports;
 if(raster)FreeMem(raster,raster_size);
 if(tmpras)FreeMem(tmpras,sizeof(struct TmpRas));
 if(vectors)FreeMem(vectors,vectors_size);
 if(area)FreeMem(area,sizeof(struct AreaInfo));
 if(rp)FreeMem(rp,sizeof(struct RastPort));
}
int sdk_gfx_rastport_drop(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct RastSlot *slot=rast_find(token);if(!slot)return refuse(e,5,0);
 rast_release(slot);return 0;
}
/* The pinned ABI-v11 C SDK has no graphics or Intuition prototypes, so the
   cleanup calls are made by hand through the library vector: the base goes
   last on ABI-v1 and in r12 on ABI-v11 (the red zone and the stack alignment
   of the caller are kept intact). */
static void lib_call1(void *base,unsigned vector,void *a0) {
 void *function=((void **)base)[-(long)vector];
#ifdef AMI_RUST_ABI11
 __asm__ volatile(
  "pushq %%r12\n\t"
  "subq $136,%%rsp\n\t"
  "movq %%rdx,%%r12\n\t"
  "callq *%%rax\n\t"
  "addq $136,%%rsp\n\t"
  "popq %%r12\n\t"
  : "+a"(function),"+d"(base),"+D"(a0)
  :
  : "rcx","rsi","r8","r9","r10","r11","memory","cc");
#else
 ((void (*)(void *,void *))function)(a0,base);
#endif
}
static void lib_call2(void *base,unsigned vector,void *a0,void *a1) {
 void *function=((void **)base)[-(long)vector];
#ifdef AMI_RUST_ABI11
 __asm__ volatile(
  "pushq %%r12\n\t"
  "subq $136,%%rsp\n\t"
  "movq %%rdx,%%r12\n\t"
  "callq *%%rax\n\t"
  "addq $136,%%rsp\n\t"
  "popq %%r12\n\t"
  : "+a"(function),"+d"(base),"+D"(a0),"+S"(a1)
  :
  : "rcx","r8","r9","r10","r11","memory","cc");
#else
 ((void (*)(void *,void *,void *))function)(a0,a1,base);
#endif
}
#define GFX_FREE_BITMAP_VECTOR 154
#define INTUITION_CLOSE_WINDOW_VECTOR 12
#define INTUITION_UNLOCK_PUB_SCREEN_VECTOR 86
#define ASL_FREE_REQUEST_VECTOR 9
#define LOCALE_CLOSE_CATALOG_VECTOR 6
#define ICON_FREE_DISK_OBJECT_VECTOR 15
#define WB_REMOVE_APP_WINDOW_VECTOR 9
#define WB_REMOVE_APP_ICON_VECTOR 11
#define WB_REMOVE_APP_MENU_ITEM_VECTOR 13
#define LOCALE_CLOSE_LOCALE_VECTOR 7
#define GFX_CLOSE_FONT_VECTOR 13
static void gfx_free_bitmap(void *base,void *bitmap) {lib_call1(base,GFX_FREE_BITMAP_VECTOR,bitmap);}
uint64_t sdk_gfx_bitmap_register(uint64_t key,void *base,void *bitmap,SdkError *e) {
 if(own(key,e))return 0;
 if(!base || !bitmap){refuse(e,2,0);return 0;}
 struct BitmapSlot *slot=(struct BitmapSlot *)record_new(&bitmaps,KIND_BITMAP,sizeof(*slot),e);if(!slot)return 0;
 slot->base=base;slot->bitmap=bitmap;++stats.bitmaps;return slot->token;
}
/* Forgets the bitmap; the caller frees it. */
int sdk_gfx_bitmap_release(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct BitmapSlot *slot=(struct BitmapSlot *)record_find(&bitmaps,token,KIND_BITMAP);
 if(!slot)return refuse(e,5,0);
 record_release(&bitmaps,slot,sizeof(*slot));--stats.bitmaps;return 0;
}
static void bitmap_free_registered(struct BitmapSlot *slot) {
 void *base=slot->base,*bitmap=slot->bitmap;
 record_release(&bitmaps,slot,sizeof(*slot));--stats.bitmaps;
 gfx_free_bitmap(base,bitmap);
}

/* What a rastport draws into and with, read where the header is in scope. */
void *sdk_gfx_rastport_bitmap(const void *rastport) {return rastport?((const struct RastPort *)rastport)->BitMap:NULL;}
void *sdk_gfx_rastport_font(const void *rastport) {return rastport?((const struct RastPort *)rastport)->Font:NULL;}
uint32_t sdk_gfx_rastport_style(const void *rastport) {return rastport?((const struct RastPort *)rastport)->AlgoStyle:0;}
int sdk_gfx_font_info(const void *font,SdkFontInfo *out) {
 if(!font || !out)return -1;
 const struct TextFont *f=(const struct TextFont *)font;
 *out=(SdkFontInfo){.name=f->tf_Message.mn_Node.ln_Name,.height=f->tf_YSize,.width=f->tf_XSize,.baseline=f->tf_Baseline,.style=f->tf_Style,.flags=f->tf_Flags,.first=f->tf_LoChar,.last=f->tf_HiChar};
 return 0;
}

/* A record that needs a library after the program may have closed it opens the
   library once more. */
static void *library_hold(void *base) {return base?OpenLibrary((CONST_STRPTR)((struct Library *)base)->lib_Node.ln_Name,0):NULL;}
static void library_let(void *base) {CloseLibrary((struct Library *)base);}

/* Library objects that a single one-argument call gives back. */
#define DATATYPES_DISPOSE_OBJECT_VECTOR 9
static const unsigned object_vectors[]={[SDK_OBJECT_FONT]=GFX_CLOSE_FONT_VECTOR,[SDK_OBJECT_DATATYPE]=DATATYPES_DISPOSE_OBJECT_VECTOR};
uint64_t sdk_object_register(uint64_t key,int32_t kind,void *base,void *object,SdkError *e) {
 if(own(key,e))return 0;
 if(!base || !object || kind<0 || (size_t)kind>=sizeof(object_vectors)/sizeof(*object_vectors)){refuse(e,2,0);return 0;}
 struct ObjectSlot *slot=(struct ObjectSlot *)record_new(&objects,KIND_OBJECT,sizeof(*slot),e);if(!slot)return 0;
 slot->base=library_hold(base);
 if(!slot->base){record_release(&objects,slot,sizeof(*slot));refuse(e,1,ERROR_NO_FREE_STORE);return 0;}
 slot->kind=kind;slot->object=object;++object_count;return slot->token;
}
/* Forgets the object; the caller gives it back. */
int sdk_object_release(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct ObjectSlot *slot=(struct ObjectSlot *)record_find(&objects,token,KIND_OBJECT);
 if(!slot)return refuse(e,5,0);
 library_let(slot->base);record_release(&objects,slot,sizeof(*slot));--object_count;return 0;
}
size_t sdk_object_count(void) {return object_count;}
static void object_free_registered(struct ObjectSlot *slot) {
 int kind=slot->kind;void *base=slot->base,*object=slot->object;
 record_release(&objects,slot,sizeof(*slot));--object_count;
 lib_call1(base,object_vectors[kind],object);library_let(base);
}

/* A library call with up to three register arguments and a result. */
static void *lib_calln(void *base,unsigned vector,unsigned count,void *a,void *b,void *c) {
 void *function=((void **)base)[-(long)vector];
#ifdef AMI_RUST_ABI11
 register void *r10 __asm__("r10")=base;
 (void)count;
 __asm__ volatile(
  "pushq %%r12\n\t"
  "subq $136,%%rsp\n\t"
  "movq %%r10,%%r12\n\t"
  "callq *%%rax\n\t"
  "addq $136,%%rsp\n\t"
  "popq %%r12\n\t"
  : "+a"(function),"+D"(a),"+S"(b),"+d"(c),"+r"(r10)
  :
  : "rcx","r8","r9","r11","memory","cc");
 return function;
#else
 if(count==1)return ((void *(*)(void *,void *))function)(a,base);
 if(count==2)return ((void *(*)(void *,void *,void *))function)(a,b,base);
 return ((void *(*)(void *,void *,void *,void *))function)(a,b,c,base);
#endif
}

/* ARexx messages. A message belongs to its sender, and so does every argument
   string in it; the string a host puts into the reply goes to the sender. */
#define REXX_CREATE_ARGSTRING_VECTOR 21
#define REXX_DELETE_ARGSTRING_VECTOR 22
#define REXX_LENGTH_ARGSTRING_VECTOR 23
#define REXX_CREATE_MESSAGE_VECTOR 24
#define REXX_DELETE_MESSAGE_VECTOR 25
#define REXX_IS_MESSAGE_VECTOR 28
#define REXX_ARGUMENTS 16
_Static_assert(sizeof(((struct RexxMsg *)0)->rm_Args)/sizeof(IPTR)==REXX_ARGUMENTS,"ARexx argument count");
_Static_assert(SDK_REXX_ARGUMENTS==REXX_ARGUMENTS,"ARexx argument count of the bridge");
static void *rexx_string(void *base,const uint8_t *text,size_t length) {
 return lib_calln(base,REXX_CREATE_ARGSTRING_VECTOR,2,(void *)(length?text:(const uint8_t *)""),(void *)(uintptr_t)length,NULL);
}
static size_t rexx_length(void *base,void *string) {
 return string?(uint32_t)(uintptr_t)lib_calln(base,REXX_LENGTH_ARGSTRING_VECTOR,1,string,NULL,NULL):0;
}
static void rexx_string_free(void *base,void *string) {if(string)lib_call1(base,REXX_DELETE_ARGSTRING_VECTOR,string);}
static struct RexxHostSlot *rexx_host_find(uint64_t token) {return (struct RexxHostSlot *)record_find(&rexxhosts,token,KIND_REXX_HOST);}
static struct RexxCallSlot *rexx_call_find(uint64_t token) {return (struct RexxCallSlot *)record_find(&rexxcalls,token,KIND_REXX_CALL);}
uint64_t sdk_rexx_host_new(uint64_t key,void *base,const uint8_t *name,size_t length,SdkError *e) {
 if(own(key,e))return 0;
 if(!base || !name || !length || length>SDK_REXX_NAME_MAX){refuse(e,2,0);return 0;}
 struct RexxHostSlot *slot=(struct RexxHostSlot *)record_new(&rexxhosts,KIND_REXX_HOST,sizeof(*slot),e);if(!slot)return 0;
 memcpy(slot->name,name,length);slot->base=library_hold(base);
 slot->port=slot->base?CreateMsgPort():NULL;
 if(!slot->port){if(slot->base)library_let(slot->base);record_release(&rexxhosts,slot,sizeof(*slot));refuse(e,1,ERROR_NO_FREE_STORE);return 0;}
 Forbid();
 int taken=FindPort((CONST_STRPTR)slot->name)!=NULL;
 if(!taken){slot->port->mp_Node.ln_Name=(char *)slot->name;AddPort(slot->port);}
 Permit();
 if(taken){DeleteMsgPort(slot->port);library_let(slot->base);record_release(&rexxhosts,slot,sizeof(*slot));refuse(e,1,ERROR_OBJECT_EXISTS);return 0;}
 ++object_count;return slot->token;
}
uint32_t sdk_rexx_host_mask(uint64_t key,uint64_t token) {
 if(own(key,NULL))return 0;
 struct RexxHostSlot *slot=rexx_host_find(token);return slot?(1UL<<slot->port->mp_SigBit):0;
}
/* Answers the current message. The result string is only made when the sender
   asked for one and the return code is 0; otherwise the second result is the
   secondary code. Without memory for the string the sender gets an error. */
static int rexx_answer(struct RexxHostSlot *slot,int32_t code,int64_t secondary,const uint8_t *result,size_t length) {
 struct RexxMsg *message=slot->current;int status=0;
 slot->current=NULL;
 message->rm_Result1=code;message->rm_Result2=code?(IPTR)secondary:0;
 if(!code && result && (message->rm_Action&RXFF_RESULT)){
  void *string=rexx_string(slot->base,result,length);
  if(string)message->rm_Result2=(IPTR)string;
  else{message->rm_Result1=RETURN_FAIL;message->rm_Result2=ERROR_NO_FREE_STORE;status=-1;}
 }
 ReplyMsg(&message->rm_Node);return status;
}
/* Returns 1 and fills the command, which stays valid until it is answered, or
   0 if none is waiting. A command that was never answered fails first. */
int sdk_rexx_host_next(uint64_t key,uint64_t token,SdkRexxCommand *out,SdkError *e) {
 if(own(key,e))return -1;
 struct RexxHostSlot *slot=rexx_host_find(token);if(!slot || !out)return refuse(e,5,0);
 if(slot->current)rexx_answer(slot,RETURN_FAIL,0,NULL,0);
 struct Message *received;
 while((received=GetMsg(slot->port))){
  struct RexxMsg *message=(struct RexxMsg *)received;
  if(!(uint16_t)(uintptr_t)lib_calln(slot->base,REXX_IS_MESSAGE_VECTOR,1,message,NULL,NULL)){ReplyMsg(received);continue;}
  slot->current=message;
  ULONG action=(ULONG)message->rm_Action,code=action&RXCODEMASK;
  if((code!=RXCOMM && code!=RXFUNC) || !message->rm_Args[0]){rexx_answer(slot,RETURN_ERROR,0,NULL,0);continue;}
  memset(out,0,sizeof(*out));
  out->function=code==RXFUNC;out->wants_result=(action&RXFF_RESULT)!=0;
  out->count=out->function?(action&RXARGMASK)+1:1;
  for(uint32_t i=0;i<out->count;i++){
   out->arguments[i]=(const uint8_t *)message->rm_Args[i];
   out->lengths[i]=rexx_length(slot->base,(void *)message->rm_Args[i]);
  }
  return 1;
 }
 return 0;
}
int sdk_rexx_host_reply(uint64_t key,uint64_t token,int32_t code,int64_t secondary,const uint8_t *result,size_t length,SdkError *e) {
 if(own(key,e))return -1;
 struct RexxHostSlot *slot=rexx_host_find(token);if(!slot || !slot->current)return refuse(e,5,0);
 if(length>SDK_REXX_STRING_MAX){rexx_answer(slot,RETURN_FAIL,0,NULL,0);return refuse(e,2,0);}
 return rexx_answer(slot,code,secondary,result,length)?refuse(e,1,ERROR_NO_FREE_STORE):0;
}
static void rexx_host_release(struct RexxHostSlot *slot) {
 struct MsgPort *port=slot->port;struct Message *received;
 RemPort(port);
 if(slot->current)rexx_answer(slot,RETURN_FAIL,0,NULL,0);
 while((received=GetMsg(port))){
  if((uint16_t)(uintptr_t)lib_calln(slot->base,REXX_IS_MESSAGE_VECTOR,1,received,NULL,NULL)){slot->current=(struct RexxMsg *)received;rexx_answer(slot,RETURN_FAIL,0,NULL,0);}
  else ReplyMsg(received);
 }
 DeleteMsgPort(port);library_let(slot->base);
 record_release(&rexxhosts,slot,sizeof(*slot));--object_count;
}
int sdk_rexx_host_drop(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct RexxHostSlot *slot=rexx_host_find(token);if(!slot)return refuse(e,5,0);
 rexx_host_release(slot);return 0;
}
static void rexx_message_free(void *base,struct RexxMsg *message) {
 rexx_string_free(base,(void *)message->rm_Args[0]);rexx_string_free(base,message->rm_CommAddr);
 lib_call1(base,REXX_DELETE_MESSAGE_VECTOR,message);
}
uint64_t sdk_rexx_call_start(uint64_t key,void *base,const uint8_t *host,const uint8_t *text,size_t length,const uint8_t *address,size_t address_length,uint32_t flags,SdkError *e) {
 if(own(key,e))return 0;
 if(!base || !byte_name(host) || !text || length>SDK_REXX_STRING_MAX || address_length>SDK_REXX_NAME_MAX || (flags&~SDK_REXX_PROGRAM_TEXT)){refuse(e,2,0);return 0;}
 struct RexxCallSlot *slot=(struct RexxCallSlot *)record_new(&rexxcalls,KIND_REXX_CALL,sizeof(*slot),e);if(!slot)return 0;
 struct RexxMsg *message=NULL;int64_t code=ERROR_NO_FREE_STORE;
 base=slot->base=library_hold(base);slot->port=base?CreateMsgPort():NULL;
 if(slot->port)message=(struct RexxMsg *)lib_calln(base,REXX_CREATE_MESSAGE_VECTOR,3,slot->port,NULL,NULL);
 if(message){
  void *command=rexx_string(base,text,length),*start=address?rexx_string(base,address,address_length):NULL;
  message->rm_Args[0]=(IPTR)command;message->rm_CommAddr=(STRPTR)start;
  message->rm_Action=(LONG)(RXCOMM|RXFF_RESULT|((flags&SDK_REXX_PROGRAM_TEXT)?RXFF_STRING:0));
  if(command && (start || !address)){
   Forbid();
   struct MsgPort *target=FindPort((CONST_STRPTR)host);
   if(target)PutMsg(target,&message->rm_Node);
   Permit();
   if(target){slot->message=message;++object_count;return slot->token;}
   code=ERROR_OBJECT_NOT_FOUND;
  }
  rexx_message_free(base,message);
 }
 if(slot->port)DeleteMsgPort(slot->port);
 if(base)library_let(base);
 record_release(&rexxcalls,slot,sizeof(*slot));refuse(e,1,code);return 0;
}
uint32_t sdk_rexx_call_mask(uint64_t key,uint64_t token) {
 if(own(key,NULL))return 0;
 struct RexxCallSlot *slot=rexx_call_find(token);return slot?(1UL<<slot->port->mp_SigBit):0;
}
/* Returns 1 and fills the answer once the host has replied, else 0. The result
   stays valid until the call is dropped. */
int sdk_rexx_call_poll(uint64_t key,uint64_t token,SdkRexxAnswer *out,SdkError *e) {
 if(own(key,e))return -1;
 struct RexxCallSlot *slot=rexx_call_find(token);if(!slot || !out)return refuse(e,5,0);
 if(!slot->done && GetMsg(slot->port))slot->done=1;
 if(!slot->done)return 0;
 struct RexxMsg *message=slot->message;
 memset(out,0,sizeof(*out));out->code=message->rm_Result1;
 if(message->rm_Result1)out->secondary=(int64_t)message->rm_Result2;
 else if(message->rm_Result2){out->result=(const uint8_t *)message->rm_Result2;out->length=rexx_length(slot->base,(void *)message->rm_Result2);}
 return 1;
}
/* A call that is still running cannot be taken back, and waiting for it could
   last forever. Its message is then left to the host without a reply port, so
   the reply goes nowhere and the few bytes are never freed. */
static void rexx_call_release(struct RexxCallSlot *slot) {
 struct RexxMsg *message=slot->message;struct MsgPort *port=slot->port;void *base=slot->base;
 Forbid();
 if(!slot->done && GetMsg(port))slot->done=1;
 if(!slot->done)message->rm_Node.mn_ReplyPort=NULL;
 Permit();
 int done=slot->done;
 record_release(&rexxcalls,slot,sizeof(*slot));--object_count;
 if(done){
  if(!message->rm_Result1)rexx_string_free(base,(void *)message->rm_Result2);
  rexx_message_free(base,message);
 }
 DeleteMsgPort(port);library_let(base);
}
int sdk_rexx_call_drop(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct RexxCallSlot *slot=rexx_call_find(token);if(!slot)return refuse(e,5,0);
 rexx_call_release(slot);return 0;
}

/* Brokers of commodities.library. */
#define CX_CREATE_OBJECT_VECTOR 5
#define CX_BROKER_VECTOR 6
#define CX_ACTIVATE_VECTOR 7
#define CX_DELETE_ALL_VECTOR 9
#define CX_ERROR_VECTOR 11
#define CX_ATTACH_VECTOR 14
#define CX_PARSE_VECTOR 22
#define CX_MESSAGE_TYPE_VECTOR 23
#define CX_MESSAGE_ID_VECTOR 25
#define CX_ADD_EVENTS_VECTOR 30
#define CX_BROKER_COMMAND_VECTOR 33
static struct BrokerSlot *broker_find(uint64_t token) {return (struct BrokerSlot *)record_find(&brokers,token,KIND_BROKER);}
uint64_t sdk_cx_broker_new(uint64_t key,void *base,const uint8_t *name,const uint8_t *title,const uint8_t *description,int32_t priority,uint32_t flags,int32_t *reason,SdkError *e) {
 if(own(key,e))return 0;
 if(!base || !byte_name(name) || !byte_name(title) || !byte_name(description) || !reason || priority<-128 || priority>127 || (flags&~SDK_CX_SHOW_HIDE)){refuse(e,2,0);return 0;}
 *reason=0;
 struct BrokerSlot *slot=(struct BrokerSlot *)record_new(&brokers,KIND_BROKER,sizeof(*slot),e);if(!slot)return 0;
 base=slot->base=library_hold(base);slot->port=base?CreateMsgPort():NULL;
 if(!slot->port){if(base)library_let(base);record_release(&brokers,slot,sizeof(*slot));refuse(e,1,ERROR_NO_FREE_STORE);return 0;}
 struct NewBroker broker={0};LONG error=0;
 broker.nb_Version=NB_VERSION;broker.nb_Name=(CONST_STRPTR)name;broker.nb_Title=(CONST_STRPTR)title;broker.nb_Descr=(CONST_STRPTR)description;
 broker.nb_Unique=NBU_UNIQUE|NBU_NOTIFY;broker.nb_Flags=(flags&SDK_CX_SHOW_HIDE)?COF_SHOW_HIDE:0;broker.nb_Pri=(BYTE)priority;broker.nb_Port=slot->port;
 slot->broker=(CxObj *)lib_calln(base,CX_BROKER_VECTOR,2,&broker,&error,NULL);
 if(!slot->broker){*reason=error;DeleteMsgPort(slot->port);library_let(base);record_release(&brokers,slot,sizeof(*slot));refuse(e,1,0);return 0;}
 ++object_count;return slot->token;
}
uint32_t sdk_cx_broker_mask(uint64_t key,uint64_t token) {
 if(own(key,NULL))return 0;
 struct BrokerSlot *slot=broker_find(token);return slot?(1UL<<slot->port->mp_SigBit):0;
}
int sdk_cx_broker_activate(uint64_t key,uint64_t token,int32_t active_,SdkError *e) {
 if(own(key,e))return -1;
 struct BrokerSlot *slot=broker_find(token);if(!slot)return refuse(e,5,0);
 lib_calln(slot->base,CX_ACTIVATE_VECTOR,2,slot->broker,(void *)(uintptr_t)(active_?1:0),NULL);return 0;
}
static CxObj *cx_object(void *base,uintptr_t type,void *a,uintptr_t b) {
 return (CxObj *)lib_calln(base,CX_CREATE_OBJECT_VECTOR,3,(void *)type,a,(void *)b);
}
/* A filter that sends id to the port of the broker, and with swallow keeps the
   event from everybody after it. Returns NULL on failure. */
void *sdk_cx_hotkey_new(uint64_t key,uint64_t token,const uint8_t *description,int32_t id,int32_t swallow,SdkError *e) {
 if(own(key,e))return NULL;
 struct BrokerSlot *slot=broker_find(token);if(!slot){refuse(e,5,0);return NULL;}
 if(!byte_name(description)){refuse(e,2,0);return NULL;}
 void *base=slot->base;CxObj *filter=cx_object(base,CX_FILTER,(void *)description,0);
 if(!filter){refuse(e,1,ERROR_NO_FREE_STORE);return NULL;}
 int bad=(LONG)(uintptr_t)lib_calln(base,CX_ERROR_VECTOR,1,filter,NULL,NULL)!=0;
 CxObj *sender=bad?NULL:cx_object(base,CX_SEND,slot->port,(uintptr_t)(intptr_t)id),*eater=bad || !swallow?NULL:cx_object(base,CX_TRANSLATE,NULL,0);
 if(sender)lib_calln(base,CX_ATTACH_VECTOR,2,filter,sender,NULL);
 if(eater)lib_calln(base,CX_ATTACH_VECTOR,2,filter,eater,NULL);
 if(bad || !sender || (swallow && !eater)){
  lib_call1(base,CX_DELETE_ALL_VECTOR,filter);
  if(bad)refuse(e,2,0);else refuse(e,1,ERROR_NO_FREE_STORE);
  return NULL;
 }
 lib_calln(base,CX_ATTACH_VECTOR,2,slot->broker,filter,NULL);return filter;
}
int sdk_cx_hotkey_drop(uint64_t key,uint64_t token,void *hotkey,SdkError *e) {
 if(own(key,e))return -1;
 struct BrokerSlot *slot=broker_find(token);if(!slot || !hotkey)return refuse(e,5,0);
 lib_call1(slot->base,CX_DELETE_ALL_VECTOR,hotkey);return 0;
}
/* Returns 1 and fills type and id of the next message, or 0. */
int sdk_cx_broker_next(uint64_t key,uint64_t token,uint32_t *type,int32_t *id,SdkError *e) {
 if(own(key,e))return -1;
 struct BrokerSlot *slot=broker_find(token);if(!slot || !type || !id)return refuse(e,5,0);
 struct Message *message=GetMsg(slot->port);if(!message)return 0;
 *type=(uint32_t)(uintptr_t)lib_calln(slot->base,CX_MESSAGE_TYPE_VECTOR,1,message,NULL,NULL);
 *id=(int32_t)(uintptr_t)lib_calln(slot->base,CX_MESSAGE_ID_VECTOR,1,message,NULL,NULL);
 ReplyMsg(message);return 1;
}
/* Feeds the press and the release of the described key into the brokers. */
int sdk_cx_post_key(uint64_t key,uint64_t token,const uint8_t *description,SdkError *e) {
 if(own(key,e))return -1;
 struct BrokerSlot *slot=broker_find(token);if(!slot)return refuse(e,5,0);
 IX ix={0};ix.ix_Version=IX_VERSION;
 if(!byte_name(description) || (LONG)(uintptr_t)lib_calln(slot->base,CX_PARSE_VECTOR,2,(void *)description,&ix,NULL) || ix.ix_Class!=IECLASS_RAWKEY)return refuse(e,2,0);
 struct InputEvent up={0},down={0};
 down.ie_Class=up.ie_Class=IECLASS_RAWKEY;down.ie_Qualifier=up.ie_Qualifier=ix.ix_Qualifier;
 down.ie_Code=ix.ix_Code&(UWORD)~IECODE_UP_PREFIX;up.ie_Code=down.ie_Code|IECODE_UP_PREFIX;down.ie_NextEvent=&up;
 lib_call1(slot->base,CX_ADD_EVENTS_VECTOR,&down);return 0;
}
/* Sends a command to the broker with this name; the code is that of the library. */
int32_t sdk_cx_command(uint64_t key,void *base,const uint8_t *name,uint32_t command,SdkError *e) {
 if(own(key,e))return -1;
 if(!base || !byte_name(name)){refuse(e,2,0);return -1;}
 return (int32_t)(uintptr_t)lib_calln(base,CX_BROKER_COMMAND_VECTOR,2,(void *)name,(void *)(uintptr_t)command,NULL);
}
static void broker_release(struct BrokerSlot *slot) {
 struct MsgPort *port=slot->port;struct Message *message;
 lib_call1(slot->base,CX_DELETE_ALL_VECTOR,slot->broker);
 while((message=GetMsg(port)))ReplyMsg(message);
 DeleteMsgPort(port);library_let(slot->base);
 record_release(&brokers,slot,sizeof(*slot));--object_count;
}
int sdk_cx_broker_drop(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct BrokerSlot *slot=broker_find(token);if(!slot)return refuse(e,5,0);
 broker_release(slot);return 0;
}

/* Sound streams on ahi.device. No C SDK has a header for its request, which is
   an IOStdReq with these fields after it. */
struct AmiAhiRequest {
 struct IOStdReq standard;UWORD version,pad;IPTR private_[2];
 ULONG type,frequency;LONG volume,position;struct AmiAhiRequest *link;
};
#define AHI_REQUEST_VERSION 6
static struct AudioSlot *audio_find(uint64_t token) {return (struct AudioSlot *)record_find(&audios,token,KIND_AUDIO);}
/* Takes back the parts the device is done with and keeps the first error. */
static size_t audio_reap(struct AudioSlot *slot) {
 struct Message *message;size_t busy=0;
 while((message=GetMsg(slot->port)))for(size_t i=0;i<AUDIO_PARTS;i++){
  struct AudioPart *part=&slot->parts[i];
  if((struct Message *)part->request!=message)continue;
  int32_t error=(int32_t)(BYTE)part->request->standard.io_Error;
  part->busy=0;if(error && !slot->error)slot->error=error;
 }
 for(size_t i=0;i<AUDIO_PARTS;i++)busy+=slot->parts[i].busy!=0;
 return busy;
}
/* Ends all parts, the oldest first: the device then drops the ones linked to
   it as well. A part that has not reached the device yet is not found there,
   so the abort is repeated until every part is back. */
static void audio_stop(struct AudioSlot *slot) {
 int32_t error=slot->error;
 while(audio_reap(slot)){
  for(size_t i=0;i<AUDIO_PARTS;i++){
   struct AudioPart *part=&slot->parts[(slot->next+i)%AUDIO_PARTS];
   if(part->busy)AbortIO((struct IORequest *)part->request);
  }
  if(!audio_reap(slot))break;
  Delay(1);
 }
 slot->error=error;
}
static void audio_free(struct AudioSlot *slot) {
 for(size_t i=0;i<AUDIO_PARTS;i++){
  struct AudioPart *part=&slot->parts[i];
  if(part->buffer)FreeMem(part->buffer,slot->bytes);
  if(part->request)FreeMem(part->request,sizeof(*part->request));
 }
 if(slot->open)FreeMem(slot->open,sizeof(*slot->open));
 if(slot->port)DeleteMsgPort(slot->port);
 record_release(&audios,slot,sizeof(*slot));
}
uint64_t sdk_audio_open(uint64_t key,uint32_t unit,size_t bytes,SdkError *e) {
 if(own(key,e))return 0;
 if(!bytes || bytes>IO_MAX_DATA){refuse(e,2,0);return 0;}
 struct AudioSlot *slot=(struct AudioSlot *)record_new(&audios,KIND_AUDIO,sizeof(*slot),e);if(!slot)return 0;
 slot->bytes=bytes;slot->port=CreateMsgPort();
 slot->open=(struct AmiAhiRequest *)io_alloc(sizeof(*slot->open));
 int good=slot->port && slot->open;
 for(size_t i=0;i<AUDIO_PARTS && good;i++){
  struct AudioPart *part=&slot->parts[i];
  part->request=(struct AmiAhiRequest *)io_alloc(sizeof(*part->request));
  part->buffer=(uint8_t *)io_alloc(bytes);good=part->request && part->buffer;
 }
 if(!good){audio_free(slot);refuse(e,1,ERROR_NO_FREE_STORE);return 0;}
 struct IORequest *open=(struct IORequest *)slot->open;
 open->io_Message.mn_Node.ln_Type=NT_REPLYMSG;open->io_Message.mn_ReplyPort=slot->port;open->io_Message.mn_Length=sizeof(*slot->open);
 slot->open->version=AHI_REQUEST_VERSION;
 BYTE error=OpenDevice((CONST_STRPTR)"ahi.device",unit,open,0);
 if(error){audio_free(slot);refuse(e,1,error);return 0;}
 for(size_t i=0;i<AUDIO_PARTS;i++)CopyMem(slot->open,slot->parts[i].request,sizeof(*slot->open));
 ++object_count;return slot->token;
}
uint32_t sdk_audio_mask(uint64_t key,uint64_t token) {
 if(own(key,NULL))return 0;
 struct AudioSlot *slot=audio_find(token);return slot?(1UL<<slot->port->mp_SigBit):0;
}
/* Hands a part to the device: 1 if it was taken, 0 if every part is busy. */
int sdk_audio_write(uint64_t key,uint64_t token,const void *data,size_t length,const SdkAudioFormat *format,SdkError *e) {
 if(own(key,e))return -1;
 struct AudioSlot *slot=audio_find(token);if(!slot)return refuse(e,5,0);
 if(!data || !length || length>slot->bytes || !format || !format->frequency)return refuse(e,2,0);
 audio_reap(slot);
 struct AudioPart *part=&slot->parts[slot->next],*last=&slot->parts[(slot->next+AUDIO_PARTS-1)%AUDIO_PARTS];
 if(part->busy)return 0;
 memcpy(part->buffer,data,length);
 struct AmiAhiRequest *request=part->request;struct IOStdReq *standard=&request->standard;
 standard->io_Command=CMD_WRITE;standard->io_Flags=0;standard->io_Error=0;standard->io_Actual=0;
 standard->io_Data=part->buffer;standard->io_Length=(ULONG)length;standard->io_Offset=0;
 request->type=format->type;request->frequency=format->frequency;request->volume=format->volume;request->position=format->position;
 request->link=last->busy?last->request:NULL;
 part->busy=1;slot->next=(slot->next+1)%AUDIO_PARTS;
 SendIO((struct IORequest *)request);return 1;
}
/* Returns how many parts the device still has. error is the first one that
   was reported since the last call, or 0. */
int sdk_audio_pending(uint64_t key,uint64_t token,int32_t *error,SdkError *e) {
 if(own(key,e))return -1;
 struct AudioSlot *slot=audio_find(token);if(!slot || !error)return refuse(e,5,0);
 size_t busy=audio_reap(slot);*error=slot->error;slot->error=0;return (int)busy;
}
int sdk_audio_stop(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct AudioSlot *slot=audio_find(token);if(!slot)return refuse(e,5,0);
 audio_stop(slot);return 0;
}
static void audio_release(struct AudioSlot *slot) {
 audio_stop(slot);CloseDevice((struct IORequest *)slot->open);
 audio_free(slot);--object_count;
}
int sdk_audio_close(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct AudioSlot *slot=audio_find(token);if(!slot)return refuse(e,5,0);
 audio_release(slot);return 0;
}

/* Recording from ahi.device. The device has no queue of reads: two that wait both get the same sound. So a
   software interrupt takes each finished read and sends the next one at once, and the program empties the
   parts later. Without a free part the sound goes to one more part that nobody reads, and is counted.

   A read ends within a buffer of the device, and the next one has to start there. The device returns the
   place in io_Offset, but on 64-bit systems it counts the last frames with 8 in place of 4 bytes. The first
   read shows which size it uses; from that the place is known.

   The device stops to record when it finds no reader twice in a row, which short reads cause all the time.
   So one more read waits. At 10 frames a second it takes almost nothing out of each buffer and lasts. */
/* At least four parts and a fifth of a second: the device gives a whole buffer of its own at once. */
#define CAPTURE_PARTS(frequency,frames) ((frequency)/5/(frames)<4?4:(frequency)/5/(frames)+1)
#define CAPTURE_IDLE 2
/* The trial read must end within one buffer of the device: about a millisecond. */
#define CAPTURE_TRIAL(frequency) ((frequency)/1000)
#define AHI_M8S 0
#define AHI_M16S 1
#define AHI_S16S 3
struct CaptureSlot {
 uint64_t token;struct MsgPort port;struct Interrupt interrupt;struct Task *task;BYTE bit;
 struct AmiAhiRequest *open,*requests[3];uint8_t *data;
 size_t bytes,frame,skip,offset;uint32_t frequency,start,length;unsigned parts,turn,unit,target,first,full;
 int running,idling,stop;int32_t error;uint64_t lost;int8_t idle[64];
};
static struct CaptureSlot *capture_find(uint64_t token) {return (struct CaptureSlot *)record_find(&captures,token,KIND_CAPTURE);}
/* Called with interrupts off, or in the software interrupt. The two requests are used in turn, because the
   device still looks at one that it has just returned. */
static void capture_send(struct CaptureSlot *slot) {
 struct AmiAhiRequest *request=slot->requests[slot->turn];struct IOStdReq *standard=&request->standard;
 size_t length=slot->bytes;
 slot->target=slot->skip || slot->full==slot->parts?slot->parts:(slot->first+slot->full)%slot->parts;
 if(!slot->unit)length=CAPTURE_TRIAL(slot->frequency)*slot->frame;
 if(slot->skip && length>slot->skip)length=slot->skip;
 slot->length=(uint32_t)(length/slot->frame);
 standard->io_Command=CMD_READ;standard->io_Flags=0;standard->io_Error=0;standard->io_Actual=0;
 standard->io_Data=slot->data+slot->target*slot->bytes;standard->io_Length=(ULONG)length;standard->io_Offset=slot->start;
 request->type=slot->frame==4?AHI_S16S:AHI_M16S;request->frequency=slot->frequency;request->link=NULL;
 slot->running=1;SendIO((struct IORequest *)request);
}
static void capture_idle(struct CaptureSlot *slot) {
 struct AmiAhiRequest *request=slot->requests[CAPTURE_IDLE];struct IOStdReq *standard=&request->standard;
 standard->io_Command=CMD_READ;standard->io_Flags=0;standard->io_Error=0;standard->io_Actual=0;
 standard->io_Data=slot->idle;standard->io_Length=sizeof(slot->idle);standard->io_Offset=0;
 request->type=AHI_M8S;request->frequency=10;request->link=NULL;
 slot->idling=1;SendIO((struct IORequest *)request);
}
/* Where in its buffer the device stopped. It leaves the ratio of the frequencies in the request. */
static void capture_place(struct CaptureSlot *slot,const struct AmiAhiRequest *request) {
 uint32_t end=(uint32_t)request->standard.io_Offset;
 uint32_t taken=(uint32_t)(((uint64_t)slot->length*request->frequency)>>16);
 if(!slot->unit)slot->unit=taken && end>=taken*8?8:4;
 slot->start=end==slot->start+taken*slot->unit?slot->start+taken*4:end/slot->unit*4;
}
AROS_INTH1(capture_done,struct CaptureSlot *,slot) {
 AROS_INTFUNC_INIT
 struct AmiAhiRequest *request;
 while((request=(struct AmiAhiRequest *)GetMsg(&slot->port))){
  if(request==slot->requests[CAPTURE_IDLE]){
   slot->idling=0;
   if(!slot->stop && !request->standard.io_Error && !slot->error)capture_idle(slot);
   continue;
  }
  slot->running=0;
  if(slot->stop || request->standard.io_Error){
   if(!slot->stop && !slot->error)slot->error=(int32_t)(BYTE)request->standard.io_Error;
   Signal(slot->task,1UL<<slot->bit);continue;
  }
  capture_place(slot,request);
  if(slot->target<slot->parts){++slot->full;Signal(slot->task,1UL<<slot->bit);}
  else if(slot->skip)slot->skip-=slot->length*slot->frame;
  else slot->lost+=slot->length;
  slot->turn^=1;capture_send(slot);
 }
 return 0;
 AROS_INTFUNC_EXIT
}
/* What the device recorded last may be old. It gives that out first, so the first tenth of a second is
   not used. */
static void capture_start(struct CaptureSlot *slot) {
 slot->stop=0;slot->error=0;slot->unit=0;slot->start=0;slot->skip=(size_t)(slot->frequency/10)*slot->frame;
 Disable();capture_send(slot);if(!slot->idling)capture_idle(slot);Enable();
}
static void capture_stop(struct CaptureSlot *slot) {
 Disable();slot->stop=1;Enable();
 while(*(volatile int *)&slot->running){
  AbortIO((struct IORequest *)slot->requests[slot->turn]);
  if(*(volatile int *)&slot->running)Delay(1);
 }
 while(*(volatile int *)&slot->idling){
  AbortIO((struct IORequest *)slot->requests[CAPTURE_IDLE]);
  if(*(volatile int *)&slot->idling)Delay(1);
 }
}
static void capture_free(struct CaptureSlot *slot) {
 if(slot->data)FreeMem(slot->data,(slot->parts+1)*slot->bytes);
 for(size_t i=0;i<3;i++)if(slot->requests[i])FreeMem(slot->requests[i],sizeof(*slot->requests[i]));
 if(slot->open)FreeMem(slot->open,sizeof(*slot->open));
 if(slot->bit>=0){SetSignal(0,1UL<<slot->bit);FreeSignal(slot->bit);}
 record_release(&captures,slot,sizeof(*slot));
}
static void capture_release(struct CaptureSlot *slot) {
 capture_stop(slot);CloseDevice((struct IORequest *)slot->open);capture_free(slot);--object_count;
}
uint64_t sdk_capture_open(uint64_t key,uint32_t unit,uint32_t frequency,uint32_t channels,size_t frames,SdkError *e) {
 if(own(key,e))return 0;
 size_t frame=channels*2;
 if(channels<1 || channels>2 || frames<256 || frames>IO_MAX_DATA/frame || frequency<1000 || frequency>192000){refuse(e,2,0);return 0;}
 struct CaptureSlot *slot=(struct CaptureSlot *)record_new(&captures,KIND_CAPTURE,sizeof(*slot),e);if(!slot)return 0;
 slot->bytes=frames*frame;slot->parts=(unsigned)CAPTURE_PARTS(frequency,frames);slot->frame=frame;slot->frequency=frequency;slot->task=FindTask(NULL);slot->bit=AllocSignal(-1);
 slot->open=(struct AmiAhiRequest *)io_alloc(sizeof(*slot->open));
 int good=slot->bit>=0 && slot->open;
 for(size_t i=0;i<3 && good;i++)good=(slot->requests[i]=(struct AmiAhiRequest *)io_alloc(sizeof(*slot->open)))!=NULL;
 if(good)good=(slot->data=(uint8_t *)io_alloc((slot->parts+1)*slot->bytes))!=NULL;
 if(!good){capture_free(slot);refuse(e,1,ERROR_NO_FREE_STORE);return 0;}
 slot->interrupt.is_Node.ln_Type=NT_INTERRUPT;slot->interrupt.is_Node.ln_Name=(char *)"ami-rust capture";
 slot->interrupt.is_Data=slot;slot->interrupt.is_Code=(VOID_FUNC)(uintptr_t)capture_done;
 slot->port.mp_Node.ln_Type=NT_MSGPORT;slot->port.mp_Flags=PA_SOFTINT;slot->port.mp_SigTask=&slot->interrupt;NEWLIST(&slot->port.mp_MsgList);
 struct IORequest *open=(struct IORequest *)slot->open;
 open->io_Message.mn_Node.ln_Type=NT_REPLYMSG;open->io_Message.mn_ReplyPort=&slot->port;open->io_Message.mn_Length=sizeof(*slot->open);
 slot->open->version=AHI_REQUEST_VERSION;
 BYTE error=OpenDevice((CONST_STRPTR)"ahi.device",unit,open,0);
 if(error){capture_free(slot);refuse(e,1,error);return 0;}
 for(size_t i=0;i<3;i++)CopyMem(slot->open,slot->requests[i],sizeof(*slot->open));
 ++object_count;capture_start(slot);return slot->token;
}
uint32_t sdk_capture_mask(uint64_t key,uint64_t token) {
 if(own(key,NULL))return 0;
 struct CaptureSlot *slot=capture_find(token);return slot?1UL<<slot->bit:0;
}
/* Takes recorded bytes, as many as there are and fit, and returns their number. If there are none and the
   device has stopped, device_error is its error, and the next call starts the device again. */
int64_t sdk_capture_read(uint64_t key,uint64_t token,void *out,size_t size,int32_t *device_error,SdkError *e) {
 if(own(key,e))return -1;
 struct CaptureSlot *slot=capture_find(token);if(!slot)return refuse(e,5,0);
 if(!device_error || (size && !out) || size%slot->frame)return refuse(e,2,0);
 size_t done=0;*device_error=0;
 while(done<size && *(volatile unsigned *)&slot->full){
  size_t length=slot->bytes-slot->offset;if(length>size-done)length=size-done;
  memcpy((uint8_t *)out+done,slot->data+slot->first*slot->bytes+slot->offset,length);done+=length;slot->offset+=length;
  if(slot->offset==slot->bytes){Disable();slot->offset=0;slot->first=(slot->first+1)%slot->parts;--slot->full;Enable();}
 }
 if(!done && !*(volatile int *)&slot->running){
  if(slot->error){*device_error=slot->error;slot->error=0;}else capture_start(slot);
 }
 return (int64_t)done;
}
/* Returns how many frames were lost since the last call because no part was free. */
uint64_t sdk_capture_lost(uint64_t key,uint64_t token) {
 if(own(key,NULL))return 0;
 struct CaptureSlot *slot=capture_find(token);if(!slot)return 0;
 Disable();uint64_t lost=slot->lost;slot->lost=0;Enable();return lost;
}
/* Forgets what has been recorded. The part that the device fills now stays the next one. */
int sdk_capture_clear(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct CaptureSlot *slot=capture_find(token);if(!slot)return refuse(e,5,0);
 Disable();slot->first=(slot->first+slot->full)%slot->parts;slot->full=0;slot->offset=0;slot->lost=0;Enable();return 0;
}
int sdk_capture_close(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct CaptureSlot *slot=capture_find(token);if(!slot)return refuse(e,5,0);
 capture_release(slot);return 0;
}

/* A library call with up to six register arguments and a result. */
static void *lib_call(void *base,unsigned vector,unsigned count,const IPTR *a) {
 void *function=((void **)base)[-(long)vector];
#ifdef AMI_RUST_ABI11
 IPTR x[6]={0};for(unsigned i=0;i<count;i++)x[i]=a[i];
 register IPTR r8 __asm__("r8")=x[4];
 register IPTR r9 __asm__("r9")=x[5];
 register void *r10 __asm__("r10")=base;
 __asm__ volatile(
  "pushq %%r12\n\t"
  "subq $136,%%rsp\n\t"
  "movq %%r10,%%r12\n\t"
  "callq *%%rax\n\t"
  "addq $136,%%rsp\n\t"
  "popq %%r12\n\t"
  : "+a"(function),"+D"(x[0]),"+S"(x[1]),"+d"(x[2]),"+c"(x[3]),"+r"(r8),"+r"(r9),"+r"(r10)
  :
  : "r11","memory","cc");
 return function;
#else
 switch(count){
 case 0:return ((void *(*)(void *))function)(base);
 case 1:return ((void *(*)(IPTR,void *))function)(a[0],base);
 case 2:return ((void *(*)(IPTR,IPTR,void *))function)(a[0],a[1],base);
 case 3:return ((void *(*)(IPTR,IPTR,IPTR,void *))function)(a[0],a[1],a[2],base);
 case 4:return ((void *(*)(IPTR,IPTR,IPTR,IPTR,void *))function)(a[0],a[1],a[2],a[3],base);
 case 5:return ((void *(*)(IPTR,IPTR,IPTR,IPTR,IPTR,void *))function)(a[0],a[1],a[2],a[3],a[4],base);
 default:return ((void *(*)(IPTR,IPTR,IPTR,IPTR,IPTR,IPTR,void *))function)(a[0],a[1],a[2],a[3],a[4],a[5],base);
 }
#endif
}
#define CALL(base,vector,...) lib_call(base,vector,sizeof((IPTR[]){__VA_ARGS__})/sizeof(IPTR),(IPTR[]){__VA_ARGS__})

/* camd.library. A port of the program is one MidiNode with at most one link that receives and one that
   sends. The library keeps a pointer to the name of the node. */
#define CAMD_LOCK_VECTOR 5
#define CAMD_UNLOCK_VECTOR 6
#define CAMD_CREATE_MIDI_VECTOR 7
#define CAMD_DELETE_MIDI_VECTOR 8
#define CAMD_ADD_LINK_VECTOR 14
#define CAMD_REMOVE_LINK_VECTOR 15
#define CAMD_NEXT_CLUSTER_VECTOR 21
#define CAMD_PUT_MIDI_VECTOR 23
#define CAMD_GET_MIDI_VECTOR 24
#define CAMD_PUT_SYSEX_VECTOR 26
#define CAMD_GET_SYSEX_VECTOR 27
#define CAMD_TAG_BASE (TAG_USER+65)
#define CAMD_MIDI_NAME (CAMD_TAG_BASE+0)
#define CAMD_MIDI_RECV_SIGNAL (CAMD_TAG_BASE+4)
#define CAMD_MIDI_MSG_QUEUE (CAMD_TAG_BASE+6)
#define CAMD_MIDI_SYSEX_SIZE (CAMD_TAG_BASE+7)
#define CAMD_LINK_LOCATION (CAMD_TAG_BASE+0)
struct MidiSlot { uint64_t token;void *base,*node,*links[2];BYTE bit;ULONG sysex;char name[64]; };
static struct MidiSlot *midi_find(uint64_t token) {return (struct MidiSlot *)record_find(&midis,token,KIND_MIDI);}
static int midi_text(char *out,const uint8_t *text,size_t length) {
 if(!text || !length || length>63)return 0;
 for(size_t i=0;i<length;i++)if(!text[i])return 0;
 CopyMem((APTR)text,out,length);out[length]=0;return 1;
}
static void midi_release(struct MidiSlot *slot) {
 void *base=slot->base,*node=slot->node;
 for(int i=0;i<2;i++)if(slot->links[i]){void *link=slot->links[i];slot->links[i]=NULL;CALL(base,CAMD_REMOVE_LINK_VECTOR,(IPTR)link);}
 slot->node=NULL;if(node)CALL(base,CAMD_DELETE_MIDI_VECTOR,(IPTR)node);
 if(slot->bit>=0){SetSignal(0,1UL<<slot->bit);FreeSignal(slot->bit);}
 record_release(&midis,slot,sizeof(*slot));--object_count;library_let(base);
}
uint64_t sdk_midi_new(uint64_t key,void *base,const uint8_t *name,size_t length,uint32_t messages,uint32_t sysex,SdkError *e) {
 if(own(key,e))return 0;
 if(!base || !messages || messages>65535 || !sysex || sysex>1048576){refuse(e,2,0);return 0;}
 struct MidiSlot *slot=(struct MidiSlot *)record_new(&midis,KIND_MIDI,sizeof(*slot),e);if(!slot)return 0;
 slot->bit=-1;
 if(!midi_text(slot->name,name,length)){record_release(&midis,slot,sizeof(*slot));refuse(e,2,0);return 0;}
 slot->base=library_hold(base);
 if(!slot->base){record_release(&midis,slot,sizeof(*slot));refuse(e,1,ERROR_NO_FREE_STORE);return 0;}
 ++object_count;slot->bit=AllocSignal(-1);slot->sysex=sysex;
 struct TagItem tags[]={{CAMD_MIDI_NAME,(IPTR)slot->name},{CAMD_MIDI_RECV_SIGNAL,(IPTR)slot->bit},{CAMD_MIDI_MSG_QUEUE,messages},{CAMD_MIDI_SYSEX_SIZE,sysex},{TAG_DONE,0}};
 if(slot->bit>=0)slot->node=CALL(slot->base,CAMD_CREATE_MIDI_VECTOR,(IPTR)tags);
 if(!slot->node){midi_release(slot);refuse(e,1,ERROR_NO_FREE_STORE);return 0;}
 return slot->token;
}
/* Connects the port with a cluster, in place of the one before; no name only disconnects it. */
int sdk_midi_link(uint64_t key,uint64_t token,int32_t sends,const uint8_t *cluster,size_t length,SdkError *e) {
 if(own(key,e))return -1;
 struct MidiSlot *slot=midi_find(token);if(!slot)return refuse(e,5,0);
 char name[64];int which=sends?1:0;
 if(length && !midi_text(name,cluster,length))return refuse(e,2,0);
 if(slot->links[which]){void *link=slot->links[which];slot->links[which]=NULL;CALL(slot->base,CAMD_REMOVE_LINK_VECTOR,(IPTR)link);}
 if(!length)return 0;
 struct TagItem tags[]={{CAMD_LINK_LOCATION,(IPTR)name},{TAG_DONE,0}};
 slot->links[which]=CALL(slot->base,CAMD_ADD_LINK_VECTOR,(IPTR)slot->node,(IPTR)which,(IPTR)tags);
 return slot->links[which]?0:refuse(e,1,ERROR_NO_FREE_STORE);
}
uint32_t sdk_midi_mask(uint64_t key,uint64_t token) {
 if(own(key,NULL))return 0;
 struct MidiSlot *slot=midi_find(token);return slot?1UL<<slot->bit:0;
}
/* Returns 1 with the next message, its first byte on top, or 0. */
int sdk_midi_next(uint64_t key,uint64_t token,uint32_t *message,SdkError *e) {
 if(own(key,e))return -1;
 struct MidiSlot *slot=midi_find(token);if(!slot)return refuse(e,5,0);
 if(!message)return refuse(e,2,0);
 ULONG got[2]={0,0};
 if(!(BOOL)(IPTR)CALL(slot->base,CAMD_GET_MIDI_VECTOR,(IPTR)slot->node,(IPTR)got))return 0;
 *message=got[0];return 1;
}
int sdk_midi_send(uint64_t key,uint64_t token,uint32_t message,SdkError *e) {
 if(own(key,e))return -1;
 struct MidiSlot *slot=midi_find(token);if(!slot || !slot->links[1])return refuse(e,5,0);
 uint32_t status=message>>24;
 if(status<0x80 || status==0xf0 || status==0xf7)return refuse(e,2,0);
 CALL(slot->base,CAMD_PUT_MIDI_VECTOR,(IPTR)slot->links[1],message);return 0;
}
/* The library reads up to the closing byte. */
int sdk_midi_sysex_send(uint64_t key,uint64_t token,const uint8_t *data,size_t length,SdkError *e) {
 if(own(key,e))return -1;
 struct MidiSlot *slot=midi_find(token);if(!slot || !slot->links[1])return refuse(e,5,0);
 if(!data || length<2 || data[0]!=0xf0 || data[length-1]!=0xf7)return refuse(e,2,0);
 for(size_t i=1;i<length-1;i++)if(data[i]&0x80)return refuse(e,2,0);
 CALL(slot->base,CAMD_PUT_SYSEX_VECTOR,(IPTR)slot->links[1],(IPTR)data);return 0;
}
/* After a message with the status 0xf0: its bytes. */
int64_t sdk_midi_sysex_read(uint64_t key,uint64_t token,uint8_t *out,size_t size,SdkError *e) {
 if(own(key,e))return -1;
 struct MidiSlot *slot=midi_find(token);if(!slot)return refuse(e,5,0);
 if(!out || !size)return refuse(e,2,0);
 if(size>slot->sysex)size=slot->sysex;
 return (int64_t)(ULONG)(IPTR)CALL(slot->base,CAMD_GET_SYSEX_VECTOR,(IPTR)slot->node,(IPTR)out,(ULONG)size);
}
int sdk_midi_drop(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct MidiSlot *slot=midi_find(token);if(!slot)return refuse(e,5,0);
 midi_release(slot);return 0;
}
/* Copies the name of a cluster and returns its full length, or -1 after the last one. */
int64_t sdk_midi_cluster(uint64_t key,void *base,size_t index,uint8_t *out,size_t size) {
 if(own(key,NULL) || !base)return -1;
 int64_t length=-1;void *lock=CALL(base,CAMD_LOCK_VECTOR,0);
 struct Node *cluster=(struct Node *)CALL(base,CAMD_NEXT_CLUSTER_VECTOR,0);
 while(cluster && index--)cluster=(struct Node *)CALL(base,CAMD_NEXT_CLUSTER_VECTOR,(IPTR)cluster);
 if(cluster){length=0;for(const char *c=cluster->ln_Name;c && *c;c++,length++)if((size_t)length<size)out[length]=(uint8_t)*c;}
 CALL(base,CAMD_UNLOCK_VECTOR,(IPTR)lock);return length;
}

/* Intuition windows and public screens. Window structure access and message
   decoding stay here, where the SDK headers of the selected ABI are in scope. */
static struct WindowSlot *window_find(uint64_t token) {return (struct WindowSlot *)record_find(&windows,token,KIND_WINDOW);}
uint64_t sdk_intui_title_new(uint64_t key,const uint8_t *text,size_t length,SdkError *e) {
 if(own(key,e))return 0;
 if(length>SDK_TITLE_MAX || (length && !text)){refuse(e,2,0);return 0;}
 struct WindowSlot *slot=(struct WindowSlot *)record_new(&windows,KIND_WINDOW,sizeof(*slot),e);if(!slot)return 0;
 if(length)memcpy(slot->title,text,length);
 slot->title[length]=0;
 ++stats.windows;return slot->token;
}
const char *sdk_intui_title_ptr(uint64_t key,uint64_t token) {
 if(own(key,NULL))return NULL;
 struct WindowSlot *slot=window_find(token);return slot?slot->title:NULL;
}
int sdk_intui_window_set_title(uint64_t key,uint64_t token,const uint8_t *text,size_t length,SdkError *e) {
 if(own(key,e))return -1;
 struct WindowSlot *slot=window_find(token);if(!slot || !slot->window)return refuse(e,5,0);
 if(length>SDK_TITLE_MAX || (length && !text))return refuse(e,2,0);
 if(length)memcpy(slot->title,text,length);
 slot->title[length]=0;return 0;
}
int sdk_intui_window_attach(uint64_t key,uint64_t token,void *base,void *window,SdkError *e) {
 if(own(key,e))return -1;
 struct WindowSlot *slot=window_find(token);if(!slot || slot->window || !base || !window)return refuse(e,5,0);
 slot->base=base;slot->window=(struct Window *)window;slot->asked=slot->window->IDCMPFlags;slot->menu_next=MENUNULL;return 0;
}
/* Forgets a title slot whose window never opened. */
int sdk_intui_window_cancel(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct WindowSlot *slot=window_find(token);if(!slot || slot->window)return refuse(e,5,0);
 record_release(&windows,slot,sizeof(*slot));--stats.windows;return 0;
}
/* The pinned ABI-v11 C SDK has no header for the pointer class; the values are those of both systems. */
#define POINTERA_BitMap (TAG_USER+0x39001)
#define POINTERA_XOffset (TAG_USER+0x39002)
#define POINTERA_YOffset (TAG_USER+0x39003)
#define POINTERA_WordWidth (TAG_USER+0x39004)
/* ---- Menus, gadgets and the pointer of a window ----
   They belong to the record of the window and end with it, before the window closes, because GadTools
   looks at the screen once more. All text is copied: Intuition and GadTools only keep pointers. */
#define INTUITION_CLEAR_MENU_STRIP 9
#define INTUITION_MODIFY_IDCMP 25
#define INTUITION_SET_MENU_STRIP 44
#define INTUITION_REFRESH_GLIST 72
#define INTUITION_ADD_GLIST 73
#define INTUITION_REMOVE_GLIST 74
#define INTUITION_ACTIVATE_GADGET 77
#define INTUITION_NEW_OBJECT 106
#define INTUITION_DISPOSE_OBJECT 107
#define INTUITION_RESET_MENU_STRIP 117
#define INTUITION_SET_WINDOW_POINTER 136
#define GADTOOLS_CREATE_GADGET 5
#define GADTOOLS_FREE_GADGETS 6
#define GADTOOLS_SET_ATTRS 7
#define GADTOOLS_CREATE_MENUS 8
#define GADTOOLS_FREE_MENUS 9
#define GADTOOLS_LAYOUT_MENUS 11
#define GADTOOLS_GET_IMSG 12
#define GADTOOLS_REPLY_IMSG 13
#define GADTOOLS_REFRESH_WINDOW 14
#define GADTOOLS_CREATE_CONTEXT 19
#define GADTOOLS_GET_VISUAL_INFO 21
#define GADTOOLS_FREE_VISUAL_INFO 22
#define GADTOOLS_GET_ATTRS 29
struct WindowMenus {void *gadtools,*visual;struct Menu *strip;};   /* the texts follow */
/* The labels of a gadget: a table of pointers that ends with NULL, or for a list the nodes. */
struct GadgetItems {struct List list;struct Node *nodes;CONST_STRPTR *table;size_t count;};
struct GadgetEntry {struct Gadget *gadget;int kind;uint32_t id;struct GadgetItems *items;char *texts;int32_t minimum,maximum,visible;};
struct WindowGadgets {void *gadtools,*visual;struct Gadget *list;size_t count;struct GadgetEntry entry[];};
static int text_valid(const SdkText *t) {return t->length<=4096 && (!t->length || (t->text && !memchr(t->text,0,t->length)));}
static char *text_put(char **at,const SdkText *t) {
 char *text=*at;if(t->length)memcpy(text,t->text,t->length);
 text[t->length]=0;*at=text+t->length+1;return text;
}
static void window_menus_free(struct WindowSlot *slot) {
 struct WindowMenus *menus=slot->menus;if(!menus)return;
 slot->menus=NULL;slot->menu_next=MENUNULL;
 CALL(slot->base,INTUITION_CLEAR_MENU_STRIP,(IPTR)slot->window);
 if(menus->strip)CALL(menus->gadtools,GADTOOLS_FREE_MENUS,(IPTR)menus->strip);
 if(menus->visual)CALL(menus->gadtools,GADTOOLS_FREE_VISUAL_INFO,(IPTR)menus->visual);
 library_let(menus->gadtools);FreeVec(menus);
}
/* The classes that the window receives: those the program asked for and those its parts need. */
static void window_classes(struct WindowSlot *slot) {
 uint32_t need=slot->asked;
 if(slot->menus)need|=IDCMP_MENUPICK;
 if(slot->gadgets)need|=LISTVIEWIDCMP|SLIDERIDCMP|SCROLLERIDCMP|MXIDCMP|STRINGIDCMP;
 if(need!=slot->window->IDCMPFlags)CALL(slot->base,INTUITION_MODIFY_IDCMP,(IPTR)slot->window,need);
}
/* Gives the window the menus that the lines describe, instead of those it has; no lines remove them. */
int sdk_intui_window_menus(uint64_t key,uint64_t token,void *gadtools,const SdkMenuLine *lines,size_t count,SdkError *e) {
 if(own(key,e))return -1;
 struct WindowSlot *slot=window_find(token);if(!slot || !slot->window)return refuse(e,5,0);
 if(!count){window_menus_free(slot);window_classes(slot);return 0;}
 if(!gadtools || !lines || count>4096)return refuse(e,2,0);
 size_t bytes=sizeof(struct WindowMenus)+(count+1)*sizeof(struct NewMenu);
 for(size_t i=0;i<count;i++){
  const SdkMenuLine *l=&lines[i];
  if(l->kind<1 || l->kind>3 || (i==0 && l->kind!=1) || !text_valid(&l->text))return refuse(e,2,0);
  bytes+=l->text.length+3;
 }
 struct WindowMenus *menus=(struct WindowMenus *)AllocVec(bytes,MEMF_PUBLIC|MEMF_CLEAR);if(!menus)return refuse(e,1,ERROR_NO_FREE_STORE);
 struct NewMenu *all=(struct NewMenu *)(menus+1);char *at=(char *)(all+count+1);
 for(size_t i=0;i<count;i++){
  const SdkMenuLine *l=&lines[i];struct NewMenu *n=&all[i];
  n->nm_Type=l->kind==1?NM_TITLE:l->kind==2?NM_ITEM:NM_SUB;n->nm_UserData=(APTR)(uintptr_t)l->id;
  if(l->flags&SDK_MENU_BAR){n->nm_Label=NM_BARLABEL;continue;}
  n->nm_Label=(CONST_STRPTR)text_put(&at,&l->text);
  if(l->key){char *k=at;k[0]=(char)l->key;k[1]=0;at+=2;n->nm_CommKey=(CONST_STRPTR)k;}
  if(l->flags&SDK_MENU_DISABLED)n->nm_Flags|=l->kind==1?NM_MENUDISABLED:NM_ITEMDISABLED;
  if(l->flags&SDK_MENU_CHECKABLE)n->nm_Flags|=CHECKIT|(l->exclude?0:MENUTOGGLE);
  if(l->flags&SDK_MENU_CHECKED)n->nm_Flags|=CHECKED;
  n->nm_MutualExclude=(LONG)l->exclude;
 }
 all[count].nm_Type=NM_END;
 struct TagItem layout[]={{GTMN_NewLookMenus,TRUE},{TAG_DONE,0}},none[]={{TAG_DONE,0}};
 menus->gadtools=library_hold(gadtools);
 if(menus->gadtools){
  menus->visual=CALL(menus->gadtools,GADTOOLS_GET_VISUAL_INFO,(IPTR)slot->window->WScreen,(IPTR)none);
  if(menus->visual)menus->strip=(struct Menu *)CALL(menus->gadtools,GADTOOLS_CREATE_MENUS,(IPTR)all,(IPTR)none);
  if(menus->strip && (UWORD)(IPTR)CALL(menus->gadtools,GADTOOLS_LAYOUT_MENUS,(IPTR)menus->strip,(IPTR)menus->visual,(IPTR)layout)){
   window_menus_free(slot);slot->menus=menus;
   CALL(slot->base,INTUITION_SET_MENU_STRIP,(IPTR)slot->window,(IPTR)menus->strip);
   window_classes(slot);return 0;
  }
  if(menus->strip)CALL(menus->gadtools,GADTOOLS_FREE_MENUS,(IPTR)menus->strip);
  if(menus->visual)CALL(menus->gadtools,GADTOOLS_FREE_VISUAL_INFO,(IPTR)menus->visual);
  library_let(menus->gadtools);
 }
 FreeVec(menus);return refuse(e,1,0);
}
static struct MenuItem *menu_item_find(struct MenuItem *item,uint32_t id) {
 for(;item;item=item->NextItem){
  if((item->Flags&ITEMTEXT) && (uint32_t)(uintptr_t)GTMENUITEM_USERDATA(item)==id)return item;
  struct MenuItem *sub=menu_item_find(item->SubItem,id);if(sub)return sub;
 }
 return NULL;
}
static struct MenuItem *menu_item_at(struct Menu *menu,uint16_t code) {
 for(unsigned n=MENUNUM(code);menu && n;n--)menu=menu->NextMenu;
 struct MenuItem *item=menu?menu->FirstItem:NULL;
 for(unsigned n=ITEMNUM(code);item && n;n--)item=item->NextItem;
 if(!item || !item->SubItem || SUBNUM(code)==NOSUB)return item;
 item=item->SubItem;
 for(unsigned n=SUBNUM(code);item && n;n--)item=item->NextItem;
 return item;
}
/* Changes an entry, or a whole menu: what 0 is whether it can be chosen, 1 its check mark, 2 only reads the
   mark. Returns 0 or 1 for the mark before, -1 for an error. */
int sdk_intui_menu_change(uint64_t key,uint64_t token,uint32_t id,int what,int on,SdkError *e) {
 if(own(key,e))return -1;
 struct WindowSlot *slot=window_find(token);if(!slot || !slot->menus || what<0 || what>2)return refuse(e,5,0);
 struct MenuItem *item=NULL;struct Menu *menu=slot->menus->strip;
 for(;menu;menu=menu->NextMenu){
  if((uint32_t)(uintptr_t)GTMENU_USERDATA(menu)==id)break;
  if((item=menu_item_find(menu->FirstItem,id)))break;
 }
 if(!menu || (what && (!item || !(item->Flags&CHECKIT))))return refuse(e,2,0);
 int before=item && (item->Flags&CHECKED);if(what==2)return before;
 CALL(slot->base,INTUITION_CLEAR_MENU_STRIP,(IPTR)slot->window);
 if(!item)menu->Flags=on?menu->Flags|MENUENABLED:menu->Flags&~MENUENABLED;
 else{UWORD bit=what?CHECKED:ITEMENABLED;item->Flags=on?item->Flags|bit:item->Flags&~bit;}
 CALL(slot->base,INTUITION_RESET_MENU_STRIP,(IPTR)slot->window,(IPTR)slot->menus->strip);
 return before;
}
static struct GadgetItems *gadget_items_new(const SdkText *items,size_t count) {
 size_t bytes=sizeof(struct GadgetItems)+count*sizeof(struct Node)+(count+1)*sizeof(CONST_STRPTR);
 for(size_t i=0;i<count;i++)bytes+=items[i].length+1;
 struct GadgetItems *all=(struct GadgetItems *)AllocVec(bytes,MEMF_PUBLIC|MEMF_CLEAR);if(!all)return NULL;
 all->count=count;all->nodes=(struct Node *)(all+1);all->table=(CONST_STRPTR *)(all->nodes+count);
 char *at=(char *)(all->table+count+1);NEWLIST(&all->list);
 for(size_t i=0;i<count;i++){
  char *text=text_put(&at,&items[i]);all->table[i]=(CONST_STRPTR)text;
  all->nodes[i].ln_Name=text;AddTail(&all->list,&all->nodes[i]);
 }
 return all;
}
static void gadgets_dispose(struct WindowGadgets *all) {
 if(all->list)CALL(all->gadtools,GADTOOLS_FREE_GADGETS,(IPTR)all->list);
 if(all->visual)CALL(all->gadtools,GADTOOLS_FREE_VISUAL_INFO,(IPTR)all->visual);
 if(all->gadtools)library_let(all->gadtools);
 for(size_t i=0;i<all->count;i++){FreeVec(all->entry[i].items);FreeVec(all->entry[i].texts);}
 FreeVec(all);
}
static void window_gadgets_free(struct WindowSlot *slot) {
 struct WindowGadgets *all=slot->gadgets;if(!all)return;
 CALL(slot->base,INTUITION_REMOVE_GLIST,(IPTR)slot->window,(IPTR)all->list,(IPTR)-1);
 /* Nobody may read the messages about them that still wait. */
 Forbid();
 if(slot->window->UserPort){
  struct IntuiMessage *m,*next;
  for(m=(struct IntuiMessage *)slot->window->UserPort->mp_MsgList.lh_Head;(next=(struct IntuiMessage *)m->ExecMessage.mn_Node.ln_Succ);m=next)
   if(m->Class&(IDCMP_GADGETUP|IDCMP_GADGETDOWN)){Remove((struct Node *)m);ReplyMsg((struct Message *)m);}
 }
 Permit();
 slot->gadgets=NULL;gadgets_dispose(all);
}
static int gadget_kind(int kind) {
 static const unsigned char kinds[]={BUTTON_KIND,CHECKBOX_KIND,CYCLE_KIND,MX_KIND,LISTVIEW_KIND,STRING_KIND,INTEGER_KIND,SLIDER_KIND,SCROLLER_KIND,TEXT_KIND};
 return kind<0 || (size_t)kind>=sizeof(kinds)?-1:kinds[kind];
}
static int gadget_valid(const SdkGadget *g) {
 if(gadget_kind(g->kind)<0 || g->width<=0 || g->height<=0 || !text_valid(&g->label) || !text_valid(&g->text))return 0;
 if(g->item_count>65535 || (g->item_count && !g->items))return 0;
 for(size_t i=0;i<g->item_count;i++)if(!text_valid(&g->items[i]))return 0;
 if((g->kind==SDK_GADGET_CYCLE || g->kind==SDK_GADGET_RADIO) && (!g->item_count || g->value<0 || (size_t)g->value>=g->item_count))return 0;
 if(g->kind==SDK_GADGET_SLIDER && (g->minimum<-32768 || g->maximum>32767 || g->minimum>=g->maximum || g->value<g->minimum || g->value>g->maximum))return 0;
 if(g->kind==SDK_GADGET_SCROLLER && (g->maximum<0 || g->visible<1 || g->value<0))return 0;
 if(g->kind==SDK_GADGET_STRING && (g->maximum<1 || g->maximum>4095 || g->text.length>(size_t)g->maximum))return 0;
 return 1;
}
/* Gives the window the gadgets, instead of those it has; none remove them. The positions count from the
   inside of the borders. */
int sdk_intui_window_gadgets(uint64_t key,uint64_t token,void *gadtools,const SdkGadget *gadgets,size_t count,SdkError *e) {
 if(own(key,e))return -1;
 struct WindowSlot *slot=window_find(token);if(!slot || !slot->window)return refuse(e,5,0);
 if(!count){window_gadgets_free(slot);window_classes(slot);return 0;}
 if(!gadtools || !gadgets || count>4096)return refuse(e,2,0);
 for(size_t i=0;i<count;i++)if(!gadget_valid(&gadgets[i]))return refuse(e,2,(int64_t)i);
 struct WindowGadgets *all=(struct WindowGadgets *)AllocVec(sizeof(*all)+count*sizeof(struct GadgetEntry),MEMF_PUBLIC|MEMF_CLEAR);
 if(!all)return refuse(e,1,ERROR_NO_FREE_STORE);
 struct Window *window=slot->window;struct TagItem none[]={{TAG_DONE,0}};
 struct Gadget *last=NULL;size_t failed=0;
 all->count=count;all->gadtools=library_hold(gadtools);
 if(all->gadtools)all->visual=CALL(all->gadtools,GADTOOLS_GET_VISUAL_INFO,(IPTR)window->WScreen,(IPTR)none);
 if(all->visual)last=(struct Gadget *)CALL(all->gadtools,GADTOOLS_CREATE_CONTEXT,(IPTR)&all->list);
 for(size_t i=0;last && i<count;i++){
  const SdkGadget *g=&gadgets[i];struct GadgetEntry *entry=&all->entry[i];failed=i+1;
  struct NewGadget new_;memset(&new_,0,sizeof(new_));
  /* GadTools copies neither the label nor the contents of some kinds. */
  entry->kind=g->kind;entry->id=g->id;entry->minimum=g->minimum;entry->maximum=g->maximum;entry->visible=g->visible;
  entry->items=gadget_items_new(g->items,g->item_count);
  entry->texts=(char *)AllocVec(g->label.length+g->text.length+2,MEMF_PUBLIC);
  if(!entry->items || !entry->texts){last=NULL;break;}
  char *at=entry->texts,*label_text=text_put(&at,&g->label),*content=text_put(&at,&g->text);
  new_.ng_LeftEdge=(WORD)(g->left+window->BorderLeft);new_.ng_TopEdge=(WORD)(g->top+window->BorderTop);
  new_.ng_Width=(WORD)g->width;new_.ng_Height=(WORD)g->height;
  new_.ng_GadgetText=g->label.length?(CONST_STRPTR)label_text:NULL;new_.ng_TextAttr=window->WScreen->Font;
  new_.ng_GadgetID=(UWORD)(i+1);new_.ng_VisualInfo=all->visual;
  static const unsigned places[]={0,PLACETEXT_LEFT,PLACETEXT_RIGHT,PLACETEXT_ABOVE,PLACETEXT_BELOW};
  unsigned place=(g->flags>>SDK_GADGET_PLACE_SHIFT)&7;
  new_.ng_Flags=place && place<5?places[place]:g->kind==SDK_GADGET_BUTTON?PLACETEXT_IN:g->kind==SDK_GADGET_LIST?PLACETEXT_ABOVE:PLACETEXT_LEFT;
  struct TagItem tags[10];size_t n=0;
#define TAG(t,d) (tags[n].ti_Tag=(t),tags[n].ti_Data=(IPTR)(d),n++)
  TAG(GA_Disabled,(g->flags&SDK_GADGET_DISABLED)!=0);
  switch(g->kind){
  case SDK_GADGET_CHECKBOX:TAG(GTCB_Checked,g->value!=0);TAG(GTCB_Scaled,TRUE);break;
  case SDK_GADGET_CYCLE:TAG(GTCY_Labels,entry->items->table);TAG(GTCY_Active,g->value);break;
  case SDK_GADGET_RADIO:TAG(GTMX_Labels,entry->items->table);TAG(GTMX_Active,g->value);TAG(GTMX_Spacing,4);break;
  case SDK_GADGET_LIST:
   TAG(GTLV_Labels,&entry->items->list);TAG(GTLV_ReadOnly,(g->flags&SDK_GADGET_READ_ONLY)!=0);
   if(!(g->flags&SDK_GADGET_READ_ONLY))TAG(GTLV_ShowSelected,0);
   if(g->value>=0)TAG(GTLV_Selected,g->value);
   break;
  case SDK_GADGET_STRING:TAG(GTST_String,content);TAG(GTST_MaxChars,g->maximum);break;
  case SDK_GADGET_INTEGER:TAG(GTIN_Number,g->value);TAG(GTIN_MaxChars,11);break;
  case SDK_GADGET_SLIDER:TAG(GTSL_Min,g->minimum);TAG(GTSL_Max,g->maximum);TAG(GTSL_Level,g->value);break;
  case SDK_GADGET_SCROLLER:TAG(GTSC_Total,g->maximum);TAG(GTSC_Visible,g->visible);TAG(GTSC_Top,g->value);TAG(GTSC_Arrows,16);break;
  case SDK_GADGET_TEXT:TAG(GTTX_Text,content);TAG(GTTX_CopyText,TRUE);TAG(GTTX_Border,TRUE);TAG(GTTX_Clipped,TRUE);break;
  }
  if(g->kind==SDK_GADGET_SLIDER || g->kind==SDK_GADGET_SCROLLER){TAG(PGA_Freedom,g->flags&SDK_GADGET_VERTICAL?LORIENT_VERT:LORIENT_HORIZ);TAG(GA_RelVerify,TRUE);TAG(GA_Immediate,TRUE);}
  TAG(TAG_DONE,0);
#undef TAG
  last=(struct Gadget *)CALL(all->gadtools,GADTOOLS_CREATE_GADGET,(IPTR)gadget_kind(g->kind),(IPTR)last,(IPTR)&new_,(IPTR)tags);
  entry->gadget=last;
 }
 if(!last){gadgets_dispose(all);return refuse(e,1,(int64_t)failed);}
 window_gadgets_free(slot);slot->gadgets=all;window_classes(slot);
 CALL(slot->base,INTUITION_ADD_GLIST,(IPTR)window,(IPTR)all->list,(IPTR)-1,(IPTR)-1,0);
 CALL(slot->base,INTUITION_REFRESH_GLIST,(IPTR)all->list,(IPTR)window,0,(IPTR)-1);
 CALL(all->gadtools,GADTOOLS_REFRESH_WINDOW,(IPTR)window,0);
 return 0;
}
static struct GadgetEntry *gadget_find(struct WindowSlot *slot,uint32_t id) {
 if(slot && slot->gadgets)for(size_t i=0;i<slot->gadgets->count;i++)if(slot->gadgets->entry[i].id==id)return &slot->gadgets->entry[i];
 return NULL;
}
static IPTR gadget_attribute(struct WindowSlot *slot,struct GadgetEntry *entry,Tag tag) {
 IPTR value=0;struct TagItem get[]={{tag,(IPTR)&value},{TAG_DONE,0}};
 CALL(slot->gadgets->gadtools,GADTOOLS_GET_ATTRS,(IPTR)entry->gadget,(IPTR)slot->window,0,(IPTR)get);
 return value;
}
static int32_t gadget_value(struct WindowSlot *slot,struct GadgetEntry *entry) {
 static const Tag tags[]={0,GTCB_Checked,GTCY_Active,GTMX_Active,GTLV_Selected,0,GTIN_Number,GTSL_Level,GTSC_Top,0};
 if(!tags[entry->kind])return 0;
 IPTR value=gadget_attribute(slot,entry,tags[entry->kind]);
 if(entry->kind==SDK_GADGET_CHECKBOX)return (value&0xffff)!=0;
 if(entry->kind==SDK_GADGET_LIST)return value>0xffff?-1:(int32_t)value;
 return (int32_t)value;
}
int sdk_intui_gadget_value(uint64_t key,uint64_t token,uint32_t id,int32_t *out,SdkError *e) {
 if(own(key,e))return -1;
 struct WindowSlot *slot=window_find(token);struct GadgetEntry *entry=gadget_find(slot,id);
 if(!entry || !out)return refuse(e,2,0);
 *out=gadget_value(slot,entry);return 0;
}
/* Copies what is in a string gadget. */
int sdk_intui_gadget_text(uint64_t key,uint64_t token,uint32_t id,uint8_t *out,size_t size,size_t *length,SdkError *e) {
 if(own(key,e))return -1;
 struct WindowSlot *slot=window_find(token);struct GadgetEntry *entry=gadget_find(slot,id);
 if(!entry || entry->kind!=SDK_GADGET_STRING || !length || (size && !out))return refuse(e,2,0);
 const char *text=(const char *)gadget_attribute(slot,entry,GTST_String);
 size_t n=text?strlen(text):0;*length=n;
 if(n>size)return refuse(e,3,(int64_t)n);
 if(n)memcpy(out,text,n);
 return 0;
}
/* Changes a gadget: what 0 is its value, 1 whether it can be used (value), 2 its text, 3 its items with the
   value as the new choice, 4 makes a string or number gadget ready for typing, 5 the range of a slider or
   scroller (minimum, maximum, visible and value). */
int sdk_intui_gadget_set(uint64_t key,uint64_t token,uint32_t id,int32_t what,const SdkGadget *g,SdkError *e) {
 if(own(key,e))return -1;
 struct WindowSlot *slot=window_find(token);struct GadgetEntry *entry=gadget_find(slot,id);
 if(!entry || !g)return refuse(e,2,0);
 struct TagItem tags[5]={{TAG_DONE,0}};struct GadgetItems *old=NULL;char *text=NULL;
 switch(what){
 case 0:{
  static const Tag value_tags[]={0,GTCB_Checked,GTCY_Active,GTMX_Active,GTLV_Selected,0,GTIN_Number,GTSL_Level,GTSC_Top,0};
  Tag tag=value_tags[entry->kind];if(!tag)return refuse(e,2,0);
  if((entry->kind==SDK_GADGET_CYCLE || entry->kind==SDK_GADGET_RADIO) && (g->value<0 || (size_t)g->value>=entry->items->count))return refuse(e,2,0);
  if(entry->kind==SDK_GADGET_SLIDER && (g->value<entry->minimum || g->value>entry->maximum))return refuse(e,2,0);
  if(entry->kind==SDK_GADGET_SCROLLER && g->value<0)return refuse(e,2,0);
  tags[0].ti_Tag=tag;tags[0].ti_Data=(IPTR)(SIPTR)g->value;
  if(entry->kind==SDK_GADGET_CHECKBOX)tags[0].ti_Data=g->value!=0;
  if(entry->kind==SDK_GADGET_LIST && g->value<0)tags[0].ti_Data=(IPTR)~0UL;
  tags[1].ti_Tag=TAG_DONE;break;}
 case 1:tags[0].ti_Tag=GA_Disabled;tags[0].ti_Data=!g->value;tags[1].ti_Tag=TAG_DONE;break;
 case 2:
  if((entry->kind!=SDK_GADGET_STRING && entry->kind!=SDK_GADGET_TEXT) || !text_valid(&g->text))return refuse(e,2,0);
  if(entry->kind==SDK_GADGET_STRING && g->text.length>(size_t)entry->maximum)return refuse(e,3,entry->maximum);
  text=(char *)AllocVec(g->text.length+1,MEMF_PUBLIC);if(!text)return refuse(e,1,ERROR_NO_FREE_STORE);
  {char *at=text;text_put(&at,&g->text);}
  tags[0].ti_Tag=entry->kind==SDK_GADGET_STRING?GTST_String:GTTX_Text;tags[0].ti_Data=(IPTR)text;tags[1].ti_Tag=TAG_DONE;break;
 case 3:{
  if(entry->kind!=SDK_GADGET_LIST || g->item_count>65535 || (g->item_count && !g->items))return refuse(e,2,0);
  for(size_t i=0;i<g->item_count;i++)if(!text_valid(&g->items[i]))return refuse(e,2,0);
  struct GadgetItems *items=gadget_items_new(g->items,g->item_count);if(!items)return refuse(e,1,ERROR_NO_FREE_STORE);
  struct TagItem detach[]={{GTLV_Labels,(IPTR)~0UL},{TAG_DONE,0}};
  CALL(slot->gadgets->gadtools,GADTOOLS_SET_ATTRS,(IPTR)entry->gadget,(IPTR)slot->window,0,(IPTR)detach);
  old=entry->items;entry->items=items;
  tags[0].ti_Tag=GTLV_Labels;tags[0].ti_Data=(IPTR)&items->list;
  tags[1].ti_Tag=GTLV_Selected;tags[1].ti_Data=g->value<0?(IPTR)~0UL:(IPTR)g->value;tags[2].ti_Tag=TAG_DONE;break;}
 case 4:
  if(entry->kind!=SDK_GADGET_STRING && entry->kind!=SDK_GADGET_INTEGER)return refuse(e,2,0);
  return (UWORD)(IPTR)CALL(slot->base,INTUITION_ACTIVATE_GADGET,(IPTR)entry->gadget,(IPTR)slot->window,0)?0:refuse(e,1,0);
 case 5:
  if(entry->kind==SDK_GADGET_SLIDER){
   if(g->minimum<-32768 || g->maximum>32767 || g->minimum>=g->maximum || g->value<g->minimum || g->value>g->maximum)return refuse(e,2,0);
   tags[0]=(struct TagItem){GTSL_Min,(IPTR)(SIPTR)g->minimum};tags[1]=(struct TagItem){GTSL_Max,(IPTR)(SIPTR)g->maximum};tags[2]=(struct TagItem){GTSL_Level,(IPTR)(SIPTR)g->value};
  }else if(entry->kind==SDK_GADGET_SCROLLER){
   if(g->maximum<0 || g->visible<1 || g->value<0)return refuse(e,2,0);
   tags[0]=(struct TagItem){GTSC_Total,(IPTR)g->maximum};tags[1]=(struct TagItem){GTSC_Visible,(IPTR)g->visible};tags[2]=(struct TagItem){GTSC_Top,(IPTR)g->value};
  }else return refuse(e,2,0);
  tags[3].ti_Tag=TAG_DONE;entry->minimum=g->minimum;entry->maximum=g->maximum;entry->visible=g->visible;break;
 default:return refuse(e,2,0);
 }
 CALL(slot->gadgets->gadtools,GADTOOLS_SET_ATTRS,(IPTR)entry->gadget,(IPTR)slot->window,0,(IPTR)tags);
 FreeVec(text);FreeVec(old);return 0;
}
/* The part of a window to which drawing is limited. */
#define LAYERS_INSTALL_CLIP_REGION 29
#define GFX_OR_RECT_REGION 85
#define GFX_NEW_REGION 86
#define GFX_DISPOSE_REGION 89
static void window_clip_free(struct WindowSlot *slot) {
 struct WindowClip clip=slot->clip;if(!clip.region)return;
 memset(&slot->clip,0,sizeof(slot->clip));
 CALL(clip.layers,LAYERS_INSTALL_CLIP_REGION,(IPTR)slot->window->RPort->Layer,0);
 CALL(clip.graphics,GFX_DISPOSE_REGION,(IPTR)clip.region);
 library_let(clip.layers);library_let(clip.graphics);
}
/* Limits drawing to the rectangles (left, top, right and bottom of each), or takes the limit away. */
int sdk_intui_window_clip(uint64_t key,uint64_t token,void *graphics,void *layers,const int16_t *rectangles,size_t count,SdkError *e) {
 if(own(key,e))return -1;
 struct WindowSlot *slot=window_find(token);if(!slot || !slot->window)return refuse(e,5,0);
 if(!rectangles){window_clip_free(slot);return 0;}
 if(!graphics || !layers)return refuse(e,2,0);
 struct WindowClip clip={library_hold(graphics),library_hold(layers),NULL};int good=clip.graphics && clip.layers;
 if(good)clip.region=lib_call(graphics,GFX_NEW_REGION,0,NULL);
 good=good && clip.region;
 for(size_t i=0;good && i<count;i++){
  struct Rectangle r={rectangles[4*i],rectangles[4*i+1],rectangles[4*i+2],rectangles[4*i+3]};
  if(r.MinX<=r.MaxX && r.MinY<=r.MaxY)good=(UWORD)(IPTR)CALL(graphics,GFX_OR_RECT_REGION,(IPTR)clip.region,(IPTR)&r)!=0;
 }
 if(!good){
  if(clip.region)CALL(graphics,GFX_DISPOSE_REGION,(IPTR)clip.region);
  if(clip.layers)library_let(clip.layers);
  if(clip.graphics)library_let(clip.graphics);
  return refuse(e,1,ERROR_NO_FREE_STORE);
 }
 window_clip_free(slot);slot->clip=clip;
 CALL(layers,LAYERS_INSTALL_CLIP_REGION,(IPTR)slot->window->RPort->Layer,(IPTR)clip.region);
 return 0;
}
void *sdk_intui_screen_bitmap(const void *screen) {return screen?((const struct Screen *)screen)->RastPort.BitMap:NULL;}
void *sdk_intui_window_screen(const void *window) {return window?((const struct Window *)window)->WScreen:NULL;}
static void window_pointer_free(struct WindowSlot *slot) {
 void *pointer=slot->pointer;if(!pointer)return;
 struct TagItem none[]={{TAG_DONE,0}};slot->pointer=NULL;
 CALL(slot->base,INTUITION_SET_WINDOW_POINTER,(IPTR)slot->window,(IPTR)none);
 CALL(slot->base,INTUITION_DISPOSE_OBJECT,(IPTR)pointer);
}
/* The pointer of the window: what 0 is the usual one, 1 the busy one, 2 the image of width times height
   points, one byte each, 0 for nothing and 1 to 3 for a colour of the pointer; x and y are its hot spot. */
int sdk_intui_window_pointer(uint64_t key,uint64_t token,int what,const uint8_t *image,int32_t width,int32_t height,int32_t x,int32_t y,SdkError *e) {
 if(own(key,e))return -1;
 struct WindowSlot *slot=window_find(token);if(!slot || !slot->window)return refuse(e,5,0);
 struct TagItem tags[]={{TAG_DONE,0},{TAG_DONE,0}};void *pointer=NULL;
 if(what==1){tags[0].ti_Tag=WA_BusyPointer;tags[0].ti_Data=TRUE;}
 if(what==2){
  if(!image || width<1 || width>64 || height<1 || height>64 || x<0 || x>=width || y<0 || y>=height)return refuse(e,2,0);
  size_t row=((size_t)width+15)/16*2,plane=row*(size_t)height;
  uint8_t *bits=(uint8_t *)AllocVec(plane*2,MEMF_CHIP|MEMF_CLEAR);if(!bits)return refuse(e,1,ERROR_NO_FREE_STORE);
  for(int32_t v=0;v<height;v++)for(int32_t h=0;h<width;h++){
   uint8_t c=image[(size_t)v*(size_t)width+(size_t)h],bit=(uint8_t)(0x80>>(h&7));size_t at=(size_t)v*row+(size_t)h/8;
   if(c&1)bits[at]|=bit;
   if(c&2)bits[plane+at]|=bit;
  }
  struct BitMap map;memset(&map,0,sizeof(map));
  map.BytesPerRow=(UWORD)row;map.Rows=(UWORD)height;map.Depth=2;map.Planes[0]=bits;map.Planes[1]=bits+plane;
  /* The class copies the image. */
  struct TagItem make[]={{POINTERA_BitMap,(IPTR)&map},{POINTERA_XOffset,(IPTR)(SIPTR)-x},{POINTERA_YOffset,(IPTR)(SIPTR)-y},{POINTERA_WordWidth,row/2},{TAG_DONE,0}};
  pointer=CALL(slot->base,INTUITION_NEW_OBJECT,0,(IPTR)"pointerclass",(IPTR)make);FreeVec(bits);
  if(!pointer)return refuse(e,1,ERROR_NO_FREE_STORE);
  tags[0].ti_Tag=WA_Pointer;tags[0].ti_Data=(IPTR)pointer;
 }
 void *old=slot->pointer;
 CALL(slot->base,INTUITION_SET_WINDOW_POINTER,(IPTR)slot->window,(IPTR)tags);slot->pointer=pointer;
 if(old)CALL(slot->base,INTUITION_DISPOSE_OBJECT,(IPTR)old);
 return 0;
}
static void window_close(struct WindowSlot *slot) {
 void *base=slot->base;struct Window *window=slot->window;
 window_clip_free(slot);window_menus_free(slot);window_gadgets_free(slot);window_pointer_free(slot);
 record_release(&windows,slot,sizeof(*slot));--stats.windows;
 if(window)lib_call1(base,INTUITION_CLOSE_WINDOW_VECTOR,window);
}
int sdk_intui_window_close(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct WindowSlot *slot=window_find(token);if(!slot)return refuse(e,5,0);
 window_close(slot);return 0;
}
int sdk_intui_window_info(uint64_t key,uint64_t token,SdkWindowInfo *out,SdkError *e) {
 if(own(key,e))return -1;
 struct WindowSlot *slot=window_find(token);if(!slot || !slot->window || !out)return refuse(e,5,0);
 struct Window *w=slot->window;
 out->left=w->LeftEdge;out->top=w->TopEdge;out->width=w->Width;out->height=w->Height;
 out->border_left=w->BorderLeft;out->border_top=w->BorderTop;out->border_right=w->BorderRight;out->border_bottom=w->BorderBottom;
 out->mouse_x=w->MouseX;out->mouse_y=w->MouseY;
 out->screen_width=w->WScreen?w->WScreen->Width:0;out->screen_height=w->WScreen?w->WScreen->Height:0;
 out->signal_mask=w->UserPort?(1UL<<w->UserPort->mp_SigBit):0;
 out->rastport=w->RPort;
 return 0;
}
/* Returns 1 and fills the event, or 0 if none is waiting. Chosen menu entries and gadgets come with their
   number and value as the classes IDCMP_MENUPICK and IDCMP_GADGETUP, one event for each entry. */
int sdk_intui_next_event(uint64_t key,uint64_t token,SdkIntuiEvent *out,SdkError *e) {
 if(own(key,e))return -1;
 struct WindowSlot *slot=window_find(token);if(!slot || !slot->window || !out)return refuse(e,5,0);
 if(!slot->window->UserPort)return 0;
 for(;;){
  if(slot->menu_next!=MENUNULL && slot->menus){
   struct MenuItem *item=menu_item_at(slot->menus->strip,slot->menu_next);
   slot->menu_next=item?item->NextSelect:MENUNULL;if(!item)continue;
   memset(out,0,sizeof(*out));out->class_=IDCMP_MENUPICK;
   out->id=(uint32_t)(uintptr_t)GTMENUITEM_USERDATA(item);out->value=(item->Flags&CHECKED)!=0;return 1;
  }
  void *gadtools=slot->gadgets?slot->gadgets->gadtools:NULL;
  struct IntuiMessage *message=gadtools?(struct IntuiMessage *)CALL(gadtools,GADTOOLS_GET_IMSG,(IPTR)slot->window->UserPort):(struct IntuiMessage *)GetMsg(slot->window->UserPort);
  if(!message)return 0;
  memset(out,0,sizeof(*out));
  out->class_=message->Class;out->code=message->Code;out->qualifier=message->Qualifier;
  out->x=message->MouseX;out->y=message->MouseY;out->seconds=message->Seconds;out->micros=message->Micros;
  struct GadgetEntry *entry=NULL;
  if(gadtools && (message->Class&(IDCMP_GADGETUP|IDCMP_GADGETDOWN|IDCMP_MOUSEMOVE)) && message->IAddress){
   /* The address of a movement is a gadget only when it is one of ours. */
   for(struct Gadget *g=slot->gadgets->list;g;g=g->NextGadget)
    if(g==(struct Gadget *)message->IAddress){if(g->GadgetID && g->GadgetID<=slot->gadgets->count)entry=&slot->gadgets->entry[g->GadgetID-1];break;}
  }
  if(gadtools)CALL(gadtools,GADTOOLS_REPLY_IMSG,(IPTR)message);
  else ReplyMsg((struct Message *)message);
  if(out->class_==IDCMP_MENUPICK && slot->menus){slot->menu_next=out->code;continue;}
  if(entry){
   int moving=entry->kind==SDK_GADGET_SLIDER || entry->kind==SDK_GADGET_SCROLLER;
   if(!moving && entry->kind!=SDK_GADGET_RADIO && out->class_!=IDCMP_GADGETUP)continue;
   out->class_=IDCMP_GADGETUP;out->id=entry->id;out->value=gadget_value(slot,entry);return 1;
  }
  if(out->class_&slot->asked)return 1;
 }
}

/* Screens of this program. */
#define INTUITION_CLOSE_SCREEN 11
#define INTUITION_PUB_SCREEN_STATUS 92
#define INTUITION_OPEN_SCREEN 102
#define INTUITION_GET_DRAW_INFO 115
#define INTUITION_FREE_DRAW_INFO 116
/* Pens by colour. The owner keeps the screen open until the pen goes back. */
#define GFX_OBTAIN_BEST_PEN 140
#define GFX_SET_RGB32 142
#define GFX_GET_RGB32 150
#define GFX_RELEASE_PEN 158
#define GFX_OBTAIN_PEN 159
uint64_t sdk_gfx_pen_obtain(uint64_t key,void *graphics,void *screen,uint32_t rgb,int only,uint32_t *pen,SdkError *e) {
 if(own(key,e))return 0;
 if(!graphics || !screen || !pen){refuse(e,2,0);return 0;}
 struct PenSlot *slot=(struct PenSlot *)record_new(&pens,KIND_PEN,sizeof(*slot),e);if(!slot)return 0;
 struct ColorMap *map=((struct Screen *)screen)->ViewPort.ColorMap;LONG got=-1;
 IPTR r=(rgb>>16&255)*0x01010101UL,g=(rgb>>8&255)*0x01010101UL,b=(rgb&255)*0x01010101UL;
 struct TagItem tags[]={{OBP_Precision,PRECISION_IMAGE},{OBP_FailIfBad,FALSE},{TAG_DONE,0}};
 slot->graphics=library_hold(graphics);
 if(slot->graphics)got=(LONG)(IPTR)(only?CALL(graphics,GFX_OBTAIN_PEN,(IPTR)map,(IPTR)(ULONG)-1,r,g,b,PENF_EXCLUSIVE)
  :CALL(graphics,GFX_OBTAIN_BEST_PEN,(IPTR)map,r,g,b,(IPTR)tags));
 if(got==-1){
  if(slot->graphics)library_let(slot->graphics);
  record_release(&pens,slot,sizeof(*slot));refuse(e,1,0);return 0;
 }
 slot->screen=(struct Screen *)screen;slot->pen=(uint32_t)got;slot->own=only;*pen=slot->pen;
 /* ABI-v11 enters a new colour in the palette only. This brings it to the screen as well; for a pen
    that others use already it is the colour that it has. */
 ULONG c[3]={0};CALL(graphics,GFX_GET_RGB32,(IPTR)map,slot->pen,1,(IPTR)c);
 CALL(graphics,GFX_SET_RGB32,(IPTR)&slot->screen->ViewPort,slot->pen,c[0],c[1],c[2]);
 return slot->token;
}
static void pen_release(struct PenSlot *slot) {
 CALL(slot->graphics,GFX_RELEASE_PEN,(IPTR)slot->screen->ViewPort.ColorMap,slot->pen);
 library_let(slot->graphics);record_release(&pens,slot,sizeof(*slot));
}
int sdk_gfx_pen_release(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct PenSlot *slot=(struct PenSlot *)record_find(&pens,token,KIND_PEN);if(!slot)return refuse(e,5,0);
 pen_release(slot);return 0;
}
/* Gives a pen that only this program uses another colour. */
int sdk_gfx_pen_color(uint64_t key,uint64_t token,uint32_t rgb,SdkError *e) {
 if(own(key,e))return -1;
 struct PenSlot *slot=(struct PenSlot *)record_find(&pens,token,KIND_PEN);if(!slot || !slot->own)return refuse(e,5,0);
 CALL(slot->graphics,GFX_SET_RGB32,(IPTR)&slot->screen->ViewPort,slot->pen,(rgb>>16&255)*0x01010101UL,(rgb>>8&255)*0x01010101UL,(rgb&255)*0x01010101UL);
 return 0;
}
/* The colour of a pen of the screen. */
int sdk_gfx_color(uint64_t key,void *graphics,const void *screen,uint32_t pen,uint32_t *rgb,SdkError *e) {
 if(own(key,e))return -1;
 const struct ColorMap *map=screen?((const struct Screen *)screen)->ViewPort.ColorMap:NULL;
 if(!graphics || !map || !rgb || pen>=map->Count)return refuse(e,2,0);
 ULONG c[3]={0};CALL(graphics,GFX_GET_RGB32,(IPTR)map,pen,1,(IPTR)c);
 *rgb=(c[0]>>24)<<16|(c[1]>>24)<<8|c[2]>>24;return 0;
}
/* The display modes in the order of the system. Returns 1 for the one after previous, 0 at the end. */
#define GFX_NEXT_DISPLAY_INFO 122
#define GFX_GET_DISPLAY_INFO_DATA 126
#define GFX_BEST_MODE_ID 175
int sdk_gfx_mode_next(uint64_t key,void *graphics,uint32_t previous,SdkDisplayMode *out,SdkError *e) {
 if(own(key,e))return -1;
 if(!graphics || !out)return refuse(e,2,0);
 for(;;){
  previous=(uint32_t)(IPTR)CALL(graphics,GFX_NEXT_DISPLAY_INFO,previous);if(previous==(uint32_t)INVALID_ID)return 0;
  struct DisplayInfo info;struct DimensionInfo size;struct NameInfo name;
  memset(&info,0,sizeof(info));memset(&size,0,sizeof(size));memset(&name,0,sizeof(name));
  if(!(ULONG)(IPTR)CALL(graphics,GFX_GET_DISPLAY_INFO_DATA,0,(IPTR)&info,sizeof(info),DTAG_DISP,previous) || info.NotAvailable)continue;
  if(!(ULONG)(IPTR)CALL(graphics,GFX_GET_DISPLAY_INFO_DATA,0,(IPTR)&size,sizeof(size),DTAG_DIMS,previous))continue;
  CALL(graphics,GFX_GET_DISPLAY_INFO_DATA,0,(IPTR)&name,sizeof(name),DTAG_NAME,previous);
  memset(out,0,sizeof(*out));out->id=previous;out->depth=size.MaxDepth;
  out->width=size.Nominal.MaxX-size.Nominal.MinX+1;out->height=size.Nominal.MaxY-size.Nominal.MinY+1;
  size_t limit=sizeof(name.Name)<sizeof(out->name)-1?sizeof(name.Name):sizeof(out->name)-1;
  for(size_t i=0;i<limit && name.Name[i];i++)out->name[i]=name.Name[i];
  return 1;
 }
}
/* The mode that fits best, or 0xffffffff. */
uint32_t sdk_gfx_mode_best(void *graphics,uint32_t width,uint32_t height,uint32_t depth) {
 if(!graphics)return (uint32_t)INVALID_ID;
 struct TagItem tags[]={{BIDTAG_NominalWidth,width},{BIDTAG_NominalHeight,height},{BIDTAG_Depth,depth},{TAG_DONE,0}};
 return (uint32_t)(IPTR)CALL(graphics,GFX_BEST_MODE_ID,(IPTR)tags);
}
/* Two bitmaps of a screen: one is shown while the program draws in the other. */
#define INTUITION_ALLOC_SCREEN_BUFFER 128
#define INTUITION_FREE_SCREEN_BUFFER 129
#define INTUITION_CHANGE_SCREEN_BUFFER 130
#define GFX_INIT_RAST_PORT 33
struct ScreenBuffers { void *graphics;struct MsgPort *port;struct ScreenBuffer *buffer[2];struct RastPort rastport;int back; };
static void screen_buffers_free(struct OwnScreenSlot *slot) {
 struct ScreenBuffers *b=slot->buffers;if(!b)return;
 slot->buffers=NULL;
 /* Freeing the one that is shown brings the bitmap of the screen back. */
 for(int i=1;i>=0;i--)if(b->buffer[i]){b->buffer[i]->sb_DBufInfo->dbi_SafeMessage.mn_ReplyPort=NULL;CALL(slot->base,INTUITION_FREE_SCREEN_BUFFER,(IPTR)slot->screen,(IPTR)b->buffer[i]);}
 if(b->port)DeleteMsgPort(b->port);
 if(b->graphics)library_let(b->graphics);
 FreeVec(b);
}
int sdk_intui_screen_buffers(uint64_t key,uint64_t token,void *graphics,SdkError *e) {
 if(own(key,e))return -1;
 struct OwnScreenSlot *slot=(struct OwnScreenSlot *)record_find(&ownscreens,token,KIND_OWN_SCREEN);if(!slot)return refuse(e,5,0);
 if(!graphics){screen_buffers_free(slot);return 0;}
 if(slot->buffers)return refuse(e,5,0);
 struct ScreenBuffers *b=(struct ScreenBuffers *)AllocVec(sizeof(*b),MEMF_PUBLIC|MEMF_CLEAR);if(!b)return refuse(e,1,ERROR_NO_FREE_STORE);
 slot->buffers=b;b->graphics=library_hold(graphics);b->port=CreateMsgPort();
 b->buffer[0]=(struct ScreenBuffer *)CALL(slot->base,INTUITION_ALLOC_SCREEN_BUFFER,(IPTR)slot->screen,0,SB_SCREEN_BITMAP);
 b->buffer[1]=(struct ScreenBuffer *)CALL(slot->base,INTUITION_ALLOC_SCREEN_BUFFER,(IPTR)slot->screen,0,SB_COPY_BITMAP);
 if(!b->graphics || !b->port || !b->buffer[0] || !b->buffer[1]){screen_buffers_free(slot);return refuse(e,1,ERROR_NO_FREE_STORE);}
 CALL(graphics,GFX_INIT_RAST_PORT,(IPTR)&b->rastport);
 b->rastport.BitMap=b->buffer[1]->sb_BitMap;b->back=1;return 0;
}
void *sdk_intui_screen_back(uint64_t key,uint64_t token) {
 if(own(key,NULL))return NULL;
 struct OwnScreenSlot *slot=(struct OwnScreenSlot *)record_find(&ownscreens,token,KIND_OWN_SCREEN);
 return slot && slot->buffers?&slot->buffers->rastport:NULL;
}
/* Shows what was drawn, and waits until the other bitmap may be drawn in. */
int sdk_intui_screen_swap(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct OwnScreenSlot *slot=(struct OwnScreenSlot *)record_find(&ownscreens,token,KIND_OWN_SCREEN);
 if(!slot || !slot->buffers)return refuse(e,5,0);
 struct ScreenBuffers *b=slot->buffers;struct ScreenBuffer *next=b->buffer[b->back];
 next->sb_DBufInfo->dbi_SafeMessage.mn_ReplyPort=b->port;
 if(!(ULONG)(IPTR)CALL(slot->base,INTUITION_CHANGE_SCREEN_BUFFER,(IPTR)slot->screen,(IPTR)next))return refuse(e,1,0);
 while(!GetMsg(b->port))WaitPort(b->port);
 b->back^=1;b->rastport.BitMap=b->buffer[b->back]->sb_BitMap;return 0;
}
static void screen_info(void *base,struct Screen *screen,SdkScreenInfo *out) {
 static const UWORD order[9]={DETAILPEN,BLOCKPEN,TEXTPEN,SHINEPEN,SHADOWPEN,FILLPEN,FILLTEXTPEN,BACKGROUNDPEN,HIGHLIGHTTEXTPEN};
 memset(out,0,sizeof(*out));
 out->width=screen->Width;out->height=screen->Height;out->bar_height=screen->BarHeight+1;
 out->font_height=screen->Font?screen->Font->ta_YSize:0;out->mouse_x=screen->MouseX;out->mouse_y=screen->MouseY;
 struct DrawInfo *info=(struct DrawInfo *)CALL(base,INTUITION_GET_DRAW_INFO,(IPTR)screen);if(!info)return;
 out->depth=info->dri_Depth;
 for(int i=0;i<9;i++)if(order[i]<info->dri_NumPens)out->pens[i]=info->dri_Pens[order[i]];
 CALL(base,INTUITION_FREE_DRAW_INFO,(IPTR)screen,(IPTR)info);
}
int sdk_intui_screen_info(uint64_t key,uint64_t token,SdkScreenInfo *out,SdkError *e) {
 if(own(key,e))return -1;
 struct ScreenSlot *slot=(struct ScreenSlot *)record_find(&pubscreens,token,KIND_SCREEN);
 if(!slot || !out)return refuse(e,5,0);
 screen_info(slot->base,(struct Screen *)slot->screen,out);return 0;
}
int sdk_intui_own_screen_info(uint64_t key,uint64_t token,SdkScreenInfo *out,SdkError *e) {
 if(own(key,e))return -1;
 struct OwnScreenSlot *slot=(struct OwnScreenSlot *)record_find(&ownscreens,token,KIND_OWN_SCREEN);
 if(!slot || !out)return refuse(e,5,0);
 screen_info(slot->base,slot->screen,out);return 0;
}
uint64_t sdk_intui_own_screen_open(uint64_t key,void *base,const SdkScreen *spec,void **screen,SdkError *e) {
 if(own(key,e))return 0;
 if(!base || !spec || !screen || !text_valid(&spec->title) || !text_valid(&spec->name) || spec->title.length>SDK_TITLE_MAX || spec->name.length>63
  || spec->width<0 || spec->width>32767 || spec->height<0 || spec->height>32767 || spec->depth<0 || spec->depth>32){refuse(e,2,0);return 0;}
 struct OwnScreenSlot *slot=(struct OwnScreenSlot *)record_new(&ownscreens,KIND_OWN_SCREEN,sizeof(*slot),e);if(!slot)return 0;
 char *at=slot->title;text_put(&at,&spec->title);at=slot->name;text_put(&at,&spec->name);
 static const UWORD new_look[]={(UWORD)~0};ULONG error=0;struct TagItem tags[16];size_t n=0;
#define TAG(t,d) (tags[n].ti_Tag=(t),tags[n].ti_Data=(IPTR)(d),n++)
 TAG(SA_LikeWorkbench,TRUE);TAG(SA_Type,slot->name[0]?PUBLICSCREEN:CUSTOMSCREEN);TAG(SA_Pens,new_look);TAG(SA_SharePens,TRUE);
 TAG(SA_Title,slot->title);TAG(SA_ErrorCode,&error);
 if(slot->name[0])TAG(SA_PubName,slot->name);
 if(spec->width)TAG(SA_Width,spec->width);
 if(spec->height)TAG(SA_Height,spec->height);
 if(spec->depth)TAG(SA_Depth,spec->depth);
 if(spec->mode!=0xffffffffU)TAG(SA_DisplayID,spec->mode);
 if(spec->flags&SDK_SCREEN_BEHIND)TAG(SA_Behind,TRUE);
 if(spec->flags&SDK_SCREEN_QUIET)TAG(SA_Quiet,TRUE);
 if(spec->flags&SDK_SCREEN_AUTOSCROLL)TAG(SA_AutoScroll,TRUE);
 TAG(TAG_DONE,0);
#undef TAG
 slot->screen=(struct Screen *)CALL(base,INTUITION_OPEN_SCREEN,0,(IPTR)tags);
 if(slot->screen)slot->base=library_hold(base);
 if(!slot->base){
  if(slot->screen)CALL(base,INTUITION_CLOSE_SCREEN,(IPTR)slot->screen);
  record_release(&ownscreens,slot,sizeof(*slot));refuse(e,1,error);return 0;
 }
 if(slot->name[0])CALL(base,INTUITION_PUB_SCREEN_STATUS,(IPTR)slot->screen,0);
 ++stats.pubscreens;*screen=slot->screen;return slot->token;
}
/* Returns 0 when a window is still open on it. */
static int own_screen_close(struct OwnScreenSlot *slot) {
 void *base=slot->base;struct Screen *screen=slot->screen;
 screen_buffers_free(slot);
 /* A public screen is made private first, so that nobody can come while it closes. */
 if(slot->name[0] && !((UWORD)(IPTR)CALL(base,INTUITION_PUB_SCREEN_STATUS,(IPTR)screen,PSNF_PRIVATE)&1))return 0;
 if(!(UWORD)(IPTR)CALL(base,INTUITION_CLOSE_SCREEN,(IPTR)screen)){
  if(slot->name[0])CALL(base,INTUITION_PUB_SCREEN_STATUS,(IPTR)screen,0);
  return 0;
 }
 record_release(&ownscreens,slot,sizeof(*slot));--stats.pubscreens;library_let(base);return 1;
}
int sdk_intui_own_screen_close(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct OwnScreenSlot *slot=(struct OwnScreenSlot *)record_find(&ownscreens,token,KIND_OWN_SCREEN);
 if(!slot)return refuse(e,5,0);
 return own_screen_close(slot)?0:refuse(e,1,ERROR_OBJECT_IN_USE);
}
/* At the end of the program: waits for the windows that other programs have on a public screen. */
static void own_screen_end(struct OwnScreenSlot *slot) {while(!own_screen_close(slot))Delay(10);}
uint64_t sdk_intui_screen_register(uint64_t key,void *base,void *screen,SdkError *e) {
 if(own(key,e))return 0;
 if(!base || !screen){refuse(e,2,0);return 0;}
 struct ScreenSlot *slot=(struct ScreenSlot *)record_new(&pubscreens,KIND_SCREEN,sizeof(*slot),e);if(!slot)return 0;
 slot->base=base;slot->screen=screen;++stats.pubscreens;return slot->token;
}
int sdk_intui_screen_size(uint64_t key,uint64_t token,int32_t *width,int32_t *height,SdkError *e) {
 if(own(key,e))return -1;
 struct ScreenSlot *slot=(struct ScreenSlot *)record_find(&pubscreens,token,KIND_SCREEN);
 if(!slot || !width || !height)return refuse(e,5,0);
 *width=((struct Screen *)slot->screen)->Width;*height=((struct Screen *)slot->screen)->Height;return 0;
}
/* Forgets the lock; the caller unlocks the screen. */
int sdk_intui_screen_release(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct ScreenSlot *slot=(struct ScreenSlot *)record_find(&pubscreens,token,KIND_SCREEN);
 if(!slot)return refuse(e,5,0);
 record_release(&pubscreens,slot,sizeof(*slot));--stats.pubscreens;return 0;
}
static void screen_unlock_registered(struct ScreenSlot *slot) {
 void *base=slot->base,*screen=slot->screen;
 record_release(&pubscreens,slot,sizeof(*slot));--stats.pubscreens;
 lib_call2(base,INTUITION_UNLOCK_PUB_SCREEN_VECTOR,NULL,screen);
}

/* asl.library file requesters. The pinned ABI-v11 C SDK has no asl header, so
   the few FileRequester fields the bridge reads are declared here; on ABI-v1
   the declaration is checked against the SDK header. */
struct AmiWBArg { BPTR lock;char *name; };
struct AmiFileRequester {
 UBYTE reserved0[4];char *file;char *drawer;UBYTE reserved1[10];
 WORD left,top,width,height;UBYTE reserved2[2];
 LONG num_args;struct AmiWBArg *arg_list;void *user_data;UBYTE reserved3[8];char *pattern;
};
#ifndef AMI_RUST_ABI11
#include <libraries/asl.h>
_Static_assert(sizeof(struct AmiFileRequester)==sizeof(struct FileRequester),"asl FileRequester size");
_Static_assert(offsetof(struct AmiFileRequester,file)==offsetof(struct FileRequester,fr_File),"asl fr_File");
_Static_assert(offsetof(struct AmiFileRequester,drawer)==offsetof(struct FileRequester,fr_Drawer),"asl fr_Drawer");
_Static_assert(offsetof(struct AmiFileRequester,num_args)==offsetof(struct FileRequester,fr_NumArgs),"asl fr_NumArgs");
_Static_assert(offsetof(struct AmiFileRequester,arg_list)==offsetof(struct FileRequester,fr_ArgList),"asl fr_ArgList");
_Static_assert(offsetof(struct AmiFileRequester,pattern)==offsetof(struct FileRequester,fr_Pattern),"asl fr_Pattern");
#endif
static struct AslSlot *asl_find(uint64_t token) {return (struct AslSlot *)record_find(&aslrequests,token,KIND_ASL);}
uint64_t sdk_asl_register(uint64_t key,void *base,void *request,SdkError *e) {
 if(own(key,e))return 0;
 if(!base || !request){refuse(e,2,0);return 0;}
 struct AslSlot *slot=(struct AslSlot *)record_new(&aslrequests,KIND_ASL,sizeof(*slot),e);if(!slot)return 0;
 slot->base=base;slot->request=request;++stats.aslrequests;return slot->token;
}
/* Forgets the requester; the caller frees it. */
int sdk_asl_release(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct AslSlot *slot=asl_find(token);if(!slot)return refuse(e,5,0);
 record_release(&aslrequests,slot,sizeof(*slot));--stats.aslrequests;return 0;
}
/* How many paths the last accepted request selected: the argument list of a
   multi-selection, otherwise the single drawer and file. */
int sdk_asl_count(uint64_t key,uint64_t token,int32_t *count,SdkError *e) {
 if(own(key,e))return -1;
 struct AslSlot *slot=asl_find(token);if(!slot || !count)return refuse(e,5,0);
 struct AmiFileRequester *fr=(struct AmiFileRequester *)slot->request;
 *count=(fr->num_args>0 && fr->arg_list)?(int32_t)fr->num_args:1;return 0;
}
/* Builds path `index` into `buffer` (NUL-terminated) and returns its length. */
int sdk_asl_path(uint64_t key,uint64_t token,int32_t index,uint8_t *buffer,size_t capacity,size_t *length,SdkError *e) {
 if(own(key,e))return -1;
 struct AslSlot *slot=asl_find(token);if(!slot || !buffer || !length || capacity<2 || index<0)return refuse(e,5,0);
 struct AmiFileRequester *fr=(struct AmiFileRequester *)slot->request;
 buffer[0]=0;
 if(fr->num_args>0 && fr->arg_list){
  if(index>=fr->num_args)return refuse(e,2,0);
  struct AmiWBArg *arg=&fr->arg_list[index];
  if(arg->lock){if(!NameFromLock(arg->lock,(STRPTR)buffer,(LONG)capacity))return refuse(e,3,0);}
  if(arg->name && !AddPart((STRPTR)buffer,(CONST_STRPTR)arg->name,(ULONG)capacity))return refuse(e,3,0);
 }else{
  if(index!=0)return refuse(e,2,0);
  size_t drawer=fr->drawer?strlen(fr->drawer):0;
  if(drawer>=capacity)return refuse(e,3,0);
  if(drawer)memcpy(buffer,fr->drawer,drawer);
  buffer[drawer]=0;
  if(fr->file && fr->file[0] && !AddPart((STRPTR)buffer,(CONST_STRPTR)fr->file,(ULONG)capacity))return refuse(e,3,0);
 }
 *length=strlen((const char *)buffer);return 0;
}
static void asl_free_registered(struct AslSlot *slot) {
 void *base=slot->base,*request=slot->request;
 record_release(&aslrequests,slot,sizeof(*slot));--stats.aslrequests;
 lib_call1(base,ASL_FREE_REQUEST_VECTOR,request);
}

/* locale.library locales and catalogs: the bridge remembers each with the
   library base so it can close the ones the program forgets. */
static struct LocaleSlot *locale_find(uint64_t token) {return (struct LocaleSlot *)record_find(&localeobjs,token,KIND_LOCALE);}
uint64_t sdk_locale_register(uint64_t key,int32_t kind,void *base,void *object,SdkError *e) {
 if(own(key,e))return 0;
 if(!base || !object || (kind!=0 && kind!=1)){refuse(e,2,0);return 0;}
 struct LocaleSlot *slot=(struct LocaleSlot *)record_new(&localeobjs,KIND_LOCALE,sizeof(*slot),e);if(!slot)return 0;
 slot->kind=kind;slot->base=base;slot->object=object;
 if(kind==0)++stats.locales;else ++stats.catalogs;
 return slot->token;
}
/* The head of struct Locale. The pinned ABI-v11 C SDK has no locale header, so
   the fields are declared here; on ABI-v1 they are checked against the SDK
   header, and the ABI-v11 SDK's libraries/locale.h declares the same struct. */
struct AmiLocale {
 char *name;char *language;char *preferred[10];
 unsigned int flags,codeset,country,telephone;int gmt_offset;
};
#ifndef AMI_RUST_ABI11
#include <libraries/locale.h>
_Static_assert(offsetof(struct AmiLocale,name)==offsetof(struct Locale,loc_LocaleName),"locale name");
_Static_assert(offsetof(struct AmiLocale,language)==offsetof(struct Locale,loc_LanguageName),"locale language");
_Static_assert(offsetof(struct AmiLocale,preferred)==offsetof(struct Locale,loc_PrefLanguages),"locale preferred");
_Static_assert(offsetof(struct AmiLocale,gmt_offset)==offsetof(struct Locale,loc_GMTOffset),"locale gmt offset");
#endif
int sdk_locale_info(uint64_t key,uint64_t token,SdkLocaleInfo *out,SdkError *e) {
 if(own(key,e))return -1;
 struct LocaleSlot *slot=locale_find(token);if(!slot || slot->kind!=0 || !out)return refuse(e,5,0);
 const struct AmiLocale *locale=(const struct AmiLocale *)slot->object;
 out->locale_name=locale->name;out->language_name=locale->language;
 for(int i=0;i<10;i++)out->preferred[i]=locale->preferred[i];
 out->gmt_offset=locale->gmt_offset;return 0;
}
/* Forgets the object; the caller closes it. */
int sdk_locale_release(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct LocaleSlot *slot=locale_find(token);if(!slot)return refuse(e,5,0);
 if(slot->kind==0)--stats.locales;else --stats.catalogs;
 record_release(&localeobjs,slot,sizeof(*slot));return 0;
}
static void locale_close_registered(struct LocaleSlot *slot) {
 void *base=slot->base,*object=slot->object;int kind=slot->kind;
 if(kind==0)--stats.locales;else --stats.catalogs;
 record_release(&localeobjs,slot,sizeof(*slot));
 lib_call1(base,kind==0?LOCALE_CLOSE_LOCALE_VECTOR:LOCALE_CLOSE_CATALOG_VECTOR,object);
}

/* icon.library disk objects and Workbench application objects. The pinned
   ABI-v11 C SDK has no workbench headers, so the parts of DiskObject and
   AppMessage the bridge reads are declared here; on ABI-v1 the declarations
   are checked against the SDK header, and the ABI-v11 SDK's header declares
   the same structures. */
struct AmiDiskObject {
 UWORD magic;UWORD version;struct Gadget gadget;UBYTE type;
 char *default_tool;char **tool_types;LONG current_x;LONG current_y;void *drawer_data;char *tool_window;LONG stack_size;
};
struct AmiAppMessage {
 struct Message message;UWORD type;IPTR user_data;IPTR id;LONG num_args;struct AmiWBArg *arg_list;
 UWORD version;UWORD class_;WORD mouse_x;WORD mouse_y;ULONG seconds;ULONG micros;ULONG reserved[8];
};
#ifndef AMI_RUST_ABI11
#include <workbench/workbench.h>
_Static_assert(sizeof(struct AmiDiskObject)==sizeof(struct DiskObject),"DiskObject size");
_Static_assert(offsetof(struct AmiDiskObject,type)==offsetof(struct DiskObject,do_Type),"do_Type");
_Static_assert(offsetof(struct AmiDiskObject,default_tool)==offsetof(struct DiskObject,do_DefaultTool),"do_DefaultTool");
_Static_assert(offsetof(struct AmiDiskObject,tool_types)==offsetof(struct DiskObject,do_ToolTypes),"do_ToolTypes");
_Static_assert(offsetof(struct AmiDiskObject,stack_size)==offsetof(struct DiskObject,do_StackSize),"do_StackSize");
_Static_assert(offsetof(struct AmiDiskObject,current_x)==offsetof(struct DiskObject,do_CurrentX),"do_CurrentX");
_Static_assert(sizeof(struct AmiAppMessage)==sizeof(struct AppMessage),"AppMessage size");
_Static_assert(offsetof(struct AmiAppMessage,type)==offsetof(struct AppMessage,am_Type),"am_Type");
_Static_assert(offsetof(struct AmiAppMessage,user_data)==offsetof(struct AppMessage,am_UserData),"am_UserData");
_Static_assert(offsetof(struct AmiAppMessage,num_args)==offsetof(struct AppMessage,am_NumArgs),"am_NumArgs");
_Static_assert(offsetof(struct AmiAppMessage,arg_list)==offsetof(struct AppMessage,am_ArgList),"am_ArgList");
_Static_assert(offsetof(struct AmiAppMessage,class_)==offsetof(struct AppMessage,am_Class),"am_Class");
_Static_assert(offsetof(struct AmiAppMessage,mouse_x)==offsetof(struct AppMessage,am_MouseX),"am_MouseX");
_Static_assert(offsetof(struct AmiAppMessage,seconds)==offsetof(struct AppMessage,am_Seconds),"am_Seconds");
#endif
static struct IconSlot *icon_find(uint64_t token) {return (struct IconSlot *)record_find(&iconobjs,token,KIND_ICON);}
uint64_t sdk_icon_register(uint64_t key,void *base,void *object,SdkError *e) {
 if(own(key,e))return 0;
 if(!base || !object){refuse(e,2,0);return 0;}
 struct IconSlot *slot=(struct IconSlot *)record_new(&iconobjs,KIND_ICON,sizeof(*slot),e);if(!slot)return 0;
 struct AmiDiskObject *disk=(struct AmiDiskObject *)object;
 slot->base=base;slot->object=disk;slot->orig_default=disk->default_tool;slot->orig_types=disk->tool_types;
 ++stats.icons;return slot->token;
}
int sdk_icon_info(uint64_t key,uint64_t token,SdkIconInfo *out,SdkError *e) {
 if(own(key,e))return -1;
 struct IconSlot *slot=icon_find(token);if(!slot || !out)return refuse(e,5,0);
 const struct AmiDiskObject *disk=slot->object;
 out->kind=disk->type;out->stack_size=disk->stack_size;out->x=disk->current_x;out->y=disk->current_y;
 out->default_tool=disk->default_tool;out->tool_types=(const char *const *)disk->tool_types;return 0;
}
static void icon_restore(struct IconSlot *slot) {
 if(slot->own_default){slot->object->default_tool=slot->orig_default;FreeMem(slot->own_default,slot->own_default_size);slot->own_default=NULL;}
 if(slot->own_types){slot->object->tool_types=slot->orig_types;FreeMem(slot->own_types,slot->own_types_size);slot->own_types=NULL;}
}
int sdk_icon_set_default_tool(uint64_t key,uint64_t token,const uint8_t *text,size_t length,SdkError *e) {
 if(own(key,e))return -1;
 struct IconSlot *slot=icon_find(token);if(!slot)return refuse(e,5,0);
 if(length>WB_TEXT_LIMIT || (length && !text))return refuse(e,2,0);
 char *copy=(char *)AllocMem(length+1,MEMF_PUBLIC|MEMF_CLEAR);if(!copy)return refuse(e,1,ERROR_NO_FREE_STORE);
 if(length)memcpy(copy,text,length);
 if(slot->own_default)FreeMem(slot->own_default,slot->own_default_size);
 slot->own_default=copy;slot->own_default_size=length+1;slot->object->default_tool=copy;return 0;
}
int sdk_icon_set_tool_types(uint64_t key,uint64_t token,const uint8_t *const *items,const size_t *lengths,size_t count,SdkError *e) {
 if(own(key,e))return -1;
 struct IconSlot *slot=icon_find(token);if(!slot)return refuse(e,5,0);
 if(count>64 || (count && (!items || !lengths)))return refuse(e,2,0);
 size_t total=(count+1)*sizeof(char *);
 for(size_t i=0;i<count;i++){if(lengths[i]>WB_TEXT_LIMIT)return refuse(e,2,0);total+=lengths[i]+1;}
 char **array=(char **)AllocMem(total,MEMF_PUBLIC|MEMF_CLEAR);if(!array)return refuse(e,1,ERROR_NO_FREE_STORE);
 char *text=(char *)(array+count+1);
 for(size_t i=0;i<count;i++){array[i]=text;if(lengths[i])memcpy(text,items[i],lengths[i]);text+=lengths[i]+1;}
 array[count]=NULL;
 if(slot->own_types)FreeMem(slot->own_types,slot->own_types_size);
 slot->own_types=array;slot->own_types_size=total;slot->object->tool_types=array;return 0;
}
int sdk_icon_set_stack(uint64_t key,uint64_t token,int32_t stack,SdkError *e) {
 if(own(key,e))return -1;
 struct IconSlot *slot=icon_find(token);if(!slot)return refuse(e,5,0);
 slot->object->stack_size=stack;return 0;
}
/* Puts the library's own tool types back and forgets the object; the caller
   frees it. */
int sdk_icon_release(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct IconSlot *slot=icon_find(token);if(!slot)return refuse(e,5,0);
 icon_restore(slot);record_release(&iconobjs,slot,sizeof(*slot));--stats.icons;return 0;
}
static void icon_free_registered(struct IconSlot *slot) {
 void *base=slot->base,*object=slot->object;
 icon_restore(slot);record_release(&iconobjs,slot,sizeof(*slot));--stats.icons;
 lib_call1(base,ICON_FREE_DISK_OBJECT_VECTOR,object);
}

static struct WbPortSlot *wbport_find(uint64_t token) {return (struct WbPortSlot *)record_find(&wbports,token,KIND_WBPORT);}
uint64_t sdk_wb_port_new(uint64_t key,SdkError *e) {
 if(own(key,e))return 0;
 struct WbPortSlot *slot=(struct WbPortSlot *)record_new(&wbports,KIND_WBPORT,sizeof(*slot),e);if(!slot)return 0;
 slot->port=CreateMsgPort();
 if(!slot->port){record_release(&wbports,slot,sizeof(*slot));refuse(e,1,ERROR_NO_FREE_STORE);return 0;}
 ++stats.wbports;return slot->token;
}
void *sdk_wb_port_ptr(uint64_t key,uint64_t token) {
 if(own(key,NULL))return NULL;
 struct WbPortSlot *slot=wbport_find(token);return slot?slot->port:NULL;
}
uint32_t sdk_wb_port_mask(uint64_t key,uint64_t token) {
 if(own(key,NULL))return 0;
 struct WbPortSlot *slot=wbport_find(token);return slot?(1UL<<slot->port->mp_SigBit):0;
}
/* Whether a message is waiting. */
int sdk_wb_port_pending(uint64_t key,uint64_t token) {
 if(own(key,NULL))return 0;
 struct WbPortSlot *slot=wbport_find(token);
 return slot && !IsListEmpty(&slot->port->mp_MsgList);
}
/* Returns 1 and fills the message (its paths are kept for sdk_wb_path until
   the next call), or 0 if none is waiting. The message is replied to here. */
int sdk_wb_port_next(uint64_t key,uint64_t token,SdkAppMessage *out,SdkError *e) {
 if(own(key,e))return -1;
 struct WbPortSlot *slot=wbport_find(token);if(!slot || !out)return refuse(e,5,0);
 struct AmiAppMessage *message=(struct AmiAppMessage *)GetMsg(slot->port);
 if(!message)return 0;
 out->type=message->type;out->class_=message->class_;out->total_args=message->num_args;
 out->mouse_x=message->mouse_x;out->mouse_y=message->mouse_y;out->seconds=message->seconds;out->micros=message->micros;
 out->id=message->id;out->user_data=message->user_data;
 slot->paths=0;
 for(LONG i=0;message->arg_list && i<message->num_args && i<WB_MAX_ARGS;i++){
  struct AmiWBArg *arg=&message->arg_list[i];char *path=slot->path[i];path[0]=0;int good=1;
  if(arg->lock && !NameFromLock(arg->lock,(STRPTR)path,WB_PATH_MAX))good=0;
  if(good && arg->name && !AddPart((STRPTR)path,(CONST_STRPTR)arg->name,WB_PATH_MAX))good=0;
  if(!good)path[0]=0;
  slot->path_length[i]=strlen(path);slot->paths=(int)i+1;
 }
 out->num_args=(uint32_t)slot->paths;
 ReplyMsg((struct Message *)message);return 1;
}
int sdk_wb_path(uint64_t key,uint64_t token,int32_t index,uint8_t *buffer,size_t capacity,size_t *length,SdkError *e) {
 if(own(key,e))return -1;
 struct WbPortSlot *slot=wbport_find(token);if(!slot || !buffer || !length)return refuse(e,5,0);
 if(index<0 || index>=slot->paths)return refuse(e,2,0);
 size_t n=slot->path_length[index];if(n+1>capacity)return refuse(e,3,0);
 memcpy(buffer,slot->path[index],n+1);*length=n;return 0;
}
static void wbport_release(struct WbPortSlot *slot) {
 struct MsgPort *port=slot->port;
 record_release(&wbports,slot,sizeof(*slot));--stats.wbports;
 struct Message *message;
 while((message=GetMsg(port)))ReplyMsg(message);
 DeleteMsgPort(port);
}
int sdk_wb_port_drop(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct WbPortSlot *slot=wbport_find(token);if(!slot)return refuse(e,5,0);
 wbport_release(slot);return 0;
}

static struct WbObjectSlot *wbobject_find(uint64_t token) {return (struct WbObjectSlot *)record_find(&wbobjects,token,KIND_WBOBJ);}
uint64_t sdk_wb_object_new(uint64_t key,int32_t kind,uint64_t port_token,const uint8_t *text,size_t length,SdkError *e) {
 if(own(key,e))return 0;
 if(kind<0 || kind>2 || length>WB_TEXT_MAX || (length && !text)){refuse(e,2,0);return 0;}
 struct WbPortSlot *port=wbport_find(port_token);if(!port){refuse(e,5,0);return 0;}
 struct WbObjectSlot *slot=(struct WbObjectSlot *)record_new(&wbobjects,KIND_WBOBJ,sizeof(*slot),e);if(!slot)return 0;
 slot->kind=kind;slot->port=port->port;if(length)memcpy(slot->text,text,length);slot->text[length]=0;
 ++stats.wbobjects;return slot->token;
}
const char *sdk_wb_object_text(uint64_t key,uint64_t token) {
 if(own(key,NULL))return NULL;
 struct WbObjectSlot *slot=wbobject_find(token);return slot?slot->text:NULL;
}
int sdk_wb_object_attach(uint64_t key,uint64_t token,void *base,void *handle,SdkError *e) {
 if(own(key,e))return -1;
 struct WbObjectSlot *slot=wbobject_find(token);if(!slot || slot->handle || !base || !handle)return refuse(e,5,0);
 slot->base=base;slot->handle=handle;return 0;
}
/* Forgets an object whose registration failed. */
int sdk_wb_object_cancel(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct WbObjectSlot *slot=wbobject_find(token);if(!slot || slot->handle)return refuse(e,5,0);
 record_release(&wbobjects,slot,sizeof(*slot));--stats.wbobjects;return 0;
}
/* Messages already queued are replied to first: SendAppWindowMessage holds
   the Workbench lock while it waits for its reply, and the removal needs that
   lock. */
static void wbobject_remove(struct WbObjectSlot *slot) {
 void *base=slot->base,*handle=slot->handle;int kind=slot->kind;struct MsgPort *port=slot->port;
 record_release(&wbobjects,slot,sizeof(*slot));--stats.wbobjects;
 if(handle && port){struct Message *message;while((message=GetMsg(port)))ReplyMsg(message);}
 if(handle)lib_call1(base,kind==0?WB_REMOVE_APP_WINDOW_VECTOR:kind==1?WB_REMOVE_APP_ICON_VECTOR:WB_REMOVE_APP_MENU_ITEM_VECTOR,handle);
}
int sdk_wb_object_remove(uint64_t key,uint64_t token,SdkError *e) {
 if(own(key,e))return -1;
 struct WbObjectSlot *slot=wbobject_find(token);if(!slot)return refuse(e,5,0);
 wbobject_remove(slot);return 0;
}
int sdk_callback(uint64_t key,uint64_t (*callback)(void *,uint64_t),void *data,uint64_t value,uint64_t *out,SdkError *e) {
 if(own(key,e))return -1;
 if(callback_active || !callback || !data || !out)return refuse(e,5,0);
 callback_active=1;*out=callback(data,value);callback_active=0;return 0;
}
#ifdef AMI_SDK_TESTING
static uint64_t counter_callback(void *p,uint64_t value){++*(unsigned *)p;return value;}
static int test_report_ledgers(void) {
 sdk_diagnostic((const uint8_t *)"[m1-ledger] blocks",18,stats.blocks);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] backing",19,stats.backing_charge);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] files",17,stats.files);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] libraries",21,stats.libraries);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] ports",17,stats.ports);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] signals",19,stats.signals);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] messages",20,stats.messages);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] directories",23,stats.directories);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] rastports",21,stats.rastports);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] bitmaps",19,stats.bitmaps);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] windows",19,stats.windows);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] pubscreens",22,stats.pubscreens);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] aslrequests",23,stats.aslrequests);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] locales",19,stats.locales);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] catalogs",20,stats.catalogs);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] icons",17,stats.icons);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] wbports",19,stats.wbports);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] wbobjects",21,stats.wbobjects);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] devices",19,stats.devices);
 sdk_diagnostic((const uint8_t *)"[m1-ledger] requests",20,stats.requests);
 sdk_diagnostic((const uint8_t *)"[m1-native] live",16,backend_live());
 sdk_diagnostic((const uint8_t *)"[m1-native] errors",18,backend_errors);
 sdk_diagnostic((const uint8_t *)"[m1-native] signal-mask-delta",29,(uint64_t)(current_task()->tc_SigAlloc^initial_signal_mask));
 return backend_live()||backend_errors||current_task()->tc_SigAlloc!=initial_signal_mask?20:0;
}
#endif
static int cleanup_remaining(void) {
 file_locks_end();
#ifdef AMI_SDK_TESTING
 test_stderr_restore();
 ami_test_phase(4);
#endif
 closing=1;callback_active=1;cleanup_error=0;cleanup_resume_ready=1;
 /* Native releases retire their registry record first. A fatal diagnostic
    during a release resumes this C drain iteratively, with no Rust frame or
    recursive teardown retry. Locals are recreated after the setjmp return. */
 if(setjmp(cleanup_resume)){cleanup_error=20;ami_sdk_diagnostic_depth=0;}
 for(size_t i=0;i<directories.capacity;i++){struct DirSlot *slot=(struct DirSlot *)directories.items[i];if(slot)dir_release(slot);}
 for(size_t i=0;i<matches.capacity;i++){struct MatchSlot *slot=(struct MatchSlot *)matches.items[i];if(slot)match_release(slot);}
 cwd_restore();
 for(size_t i=0;i<watches.capacity;i++){struct WatchSlot *slot=(struct WatchSlot *)watches.items[i];if(slot)watch_release(slot);}
 for(size_t i=0;i<captures.capacity;i++){struct CaptureSlot *slot=(struct CaptureSlot *)captures.items[i];if(slot)capture_release(slot);}
 for(size_t i=0;i<audios.capacity;i++){struct AudioSlot *slot=(struct AudioSlot *)audios.items[i];if(slot)audio_release(slot);}
 for(size_t i=0;i<brokers.capacity;i++){struct BrokerSlot *slot=(struct BrokerSlot *)brokers.items[i];if(slot)broker_release(slot);}
 for(size_t i=0;i<rexxhosts.capacity;i++){struct RexxHostSlot *slot=(struct RexxHostSlot *)rexxhosts.items[i];if(slot)rexx_host_release(slot);}
 for(size_t i=0;i<rexxcalls.capacity;i++){struct RexxCallSlot *slot=(struct RexxCallSlot *)rexxcalls.items[i];if(slot)rexx_call_release(slot);}
 for(size_t i=0;i<midis.capacity;i++){struct MidiSlot *slot=(struct MidiSlot *)midis.items[i];if(slot)midi_release(slot);}
 for(size_t i=0;i<objects.capacity;i++){struct ObjectSlot *slot=(struct ObjectSlot *)objects.items[i];if(slot)object_free_registered(slot);}
 for(size_t i=0;i<wbobjects.capacity;i++){struct WbObjectSlot *slot=(struct WbObjectSlot *)wbobjects.items[i];if(slot)wbobject_remove(slot);}
 for(size_t i=0;i<wbports.capacity;i++){struct WbPortSlot *slot=(struct WbPortSlot *)wbports.items[i];if(slot)wbport_release(slot);}
 for(size_t i=0;i<iconobjs.capacity;i++){struct IconSlot *slot=(struct IconSlot *)iconobjs.items[i];if(slot)icon_free_registered(slot);}
 for(int kind=1;kind>=0;kind--)for(size_t i=0;i<localeobjs.capacity;i++){struct LocaleSlot *slot=(struct LocaleSlot *)localeobjs.items[i];if(slot && slot->kind==kind)locale_close_registered(slot);}
 for(size_t i=0;i<aslrequests.capacity;i++){struct AslSlot *slot=(struct AslSlot *)aslrequests.items[i];if(slot)asl_free_registered(slot);}
 for(size_t i=0;i<windows.capacity;i++){struct WindowSlot *slot=(struct WindowSlot *)windows.items[i];if(slot)window_close(slot);}
 for(size_t i=0;i<pens.capacity;i++){struct PenSlot *slot=(struct PenSlot *)pens.items[i];if(slot)pen_release(slot);}
 for(size_t i=0;i<ownscreens.capacity;i++){struct OwnScreenSlot *slot=(struct OwnScreenSlot *)ownscreens.items[i];if(slot)own_screen_end(slot);}
 for(size_t i=0;i<pubscreens.capacity;i++){struct ScreenSlot *slot=(struct ScreenSlot *)pubscreens.items[i];if(slot)screen_unlock_registered(slot);}
 for(size_t i=0;i<rastports.capacity;i++){struct RastSlot *slot=(struct RastSlot *)rastports.items[i];if(slot)rast_release(slot);}
 for(size_t i=0;i<bitmaps.capacity;i++){struct BitmapSlot *slot=(struct BitmapSlot *)bitmaps.items[i];if(slot)bitmap_free_registered(slot);}
 for(size_t i=0;i<requests.capacity;i++){struct IoSlot *slot=(struct IoSlot *)requests.items[i];if(slot)io_release(slot);}
 for(size_t i=0;i<devices.capacity;i++){struct DeviceSlot *dev=(struct DeviceSlot *)devices.items[i];if(dev)device_release(dev);}
 for(size_t i=0;i<messages.capacity;i++){struct MessageSlot *m=(struct MessageSlot *)messages.items[i];if(m){detach_message(m);record_release(&messages,m,sizeof(*m));--stats.messages;}}
 for(size_t i=0;i<files.capacity;i++){struct FileSlot *slot=(struct FileSlot *)files.items[i];if(!slot)continue;BPTR f=slot->handle;record_release(&files,slot,sizeof(*slot));if(!f)continue;--stats.files;if(!Close(f)){SIPTR error=IoErr();sdk_diagnostic((const uint8_t *)"close",5,(uint64_t)error);cleanup_error=20;}}
 for(size_t i=0;i<libraries.capacity;i++){struct LibSlot *slot=(struct LibSlot *)libraries.items[i];if(!slot)continue;struct Library *l=slot->handle;record_release(&libraries,slot,sizeof(*slot));if(l){--stats.libraries;CloseLibrary(l);}}
 for(size_t i=0;i<ports.capacity;i++){struct PortSlot *slot=(struct PortSlot *)ports.items[i];if(!slot)continue;if(slot->handle)clear_port(slot);else{int s=slot->signal_slot;record_release(&ports,slot,sizeof(*slot));signals[s]=(struct SignalSlot){0};}}
 for(size_t i=0;i<SIGNAL_SLOTS;i++)if(signals[i].token){int bit=signals[i].bit;signals[i]=(struct SignalSlot){0};if(bit>=0){--stats.signals;SetSignal(0,1UL<<bit);FreeSignal(bit);}}
 while(blocks){struct Block *b=blocks;blocks=b->next;size_t total=b->total;--stats.blocks;stats.backing_charge-=b->charge;FreeMem(b,total);}
 dos64_close();
 if(mandatory_dos){struct Library *l=mandatory_dos;mandatory_dos=NULL;CloseLibrary(l);}
 if(registry_pool){
  /* The tables are the pool's last users; the pool is retired with them. */
  APTR pool=registry_pool;registry_pool=NULL;
  captures=(struct Registry){0};rastports=(struct Registry){0};bitmaps=(struct Registry){0};windows=(struct Registry){0};pubscreens=(struct Registry){0};aslrequests=(struct Registry){0};localeobjs=(struct Registry){0};iconobjs=(struct Registry){0};wbports=(struct Registry){0};wbobjects=(struct Registry){0};objects=(struct Registry){0};rexxhosts=(struct Registry){0};rexxcalls=(struct Registry){0};brokers=(struct Registry){0};audios=(struct Registry){0};watches=(struct Registry){0};matches=(struct Registry){0};ownscreens=(struct Registry){0};pens=(struct Registry){0};midis=(struct Registry){0};directories=(struct Registry){0};files=(struct Registry){0};libraries=(struct Registry){0};ports=(struct Registry){0};messages=(struct Registry){0};devices=(struct Registry){0};requests=(struct Registry){0};
  DeletePool(pool);
 }
#ifdef AMI_SDK_TESTING
 if(diagnostic_pool){APTR pool=diagnostic_pool;diagnostic_pool=NULL;DeletePool(pool);}
#endif
#ifdef AMI_SDK_TESTING
 if(test_report_ledgers())cleanup_error=20;
#endif
 uint64_t expired_key=context_key;
 if(WBenchMsg){__argc=0;__argv=NULL;}   /* they were in the pool */
 arguments=NULL;argument_count=0;context_key=0;active=0;closing=0;owner=NULL;cleanup_resume_ready=0;
#ifdef AMI_SDK_TESTING
 SdkError expired_error;uint64_t expired_out=0;unsigned expired_calls=0;
 int expired_ok=sdk_callback(expired_key,counter_callback,&expired_calls,0,&expired_out,&expired_error)==-1 && expired_error.kind==4 && !expired_calls;
 sdk_diagnostic((const uint8_t *)"[m1-counter] expired",20,expired_ok);
 if(!expired_ok)cleanup_error=20;
#else
 (void)expired_key;
#endif
 return cleanup_error;
}
int sdk_end(void) {
 if(!active || closing || !owner_is_current())return 20;
 threads_end_all();
 net_task_end();
 tls_release_all();
 return cleanup_remaining();
}
_Noreturn void sdk_fatal(uint64_t reason) {
 /* In a std thread: record the abort for the program and end the thread; the main task ends the
    program at its next safe point. */
 if(!owner_is_current()){
  Forbid();struct sdk_thread *t=thread_self();Permit();
  if(t){
   static const uint8_t text[]="ami-rust fatal in a thread\n";
   for(size_t i=0;i<sizeof(text)-1;i++)RawPutChar(text[i]);
   (void)reason;threads_request_exit(20);thread_stop(t);
  }
 }
 if(closing){
  fatal_started=1;
  /* Fixed secondary record, inside the existing diagnostic window. It cannot
     re-enter the formatter or a registered Rust callback. */
  static const uint8_t text[]="ami-rust fatal during cleanup\n";
  for(size_t i=0;i<sizeof(text)-1;i++)RawPutChar(text[i]);
  if(cleanup_resume_ready && owner_is_current())longjmp(cleanup_resume,1);
  _Exit(20);
 }
 if(!fatal_started){fatal_started=1;sdk_diagnostic((const uint8_t *)"ami-rust fatal",14,reason);}
 else{
  static const uint8_t text[]="ami-rust nested fatal\n";
  for(size_t i=0;i<sizeof(text)-1;i++)RawPutChar(text[i]);
  /* The original formatter frame is abandoned by this nonreturning path. */
  ami_sdk_diagnostic_depth=0;
 }
 if(active && owner_is_current()){threads_end_all();net_task_end();tls_release_all();int result=cleanup_remaining();(void)result;}
 /* Pinned _Exit skips user exit hooks and goes to native startup teardown. */
 _Exit(20);
}
/* ---- The stack of the main task ----
   A Shell starts a program on a stack of its own size, 40 KiB unless the user changed it, and Workbench on
   the size in the icon. Rust code needs more, so a smaller stack is replaced before anything else runs: this
   entry comes after detaching (-100) and before the Workbench message (-50), and the landing point of exit()
   (0) lies on the new stack, so exit() and _Exit() from anywhere come back here. A stack of 128 KiB and more
   is used as it is. ABI-v11 sets the global SysBase only later (-20), so both functions use the argument. */
#define MAIN_STACK_BYTES 131072UL
extern void ___startup_entries_next(struct ExecBase *);
static void main_stack_refused(struct Process *me,struct ExecBase *SysBase) {
 static const char text[]="Not enough memory for a stack of 128 KiB\n";
 if(me->pr_CLI){BPTR out=Output();if(out)Write(out,(APTR)text,sizeof(text)-1);SetIoErr(ERROR_NO_FREE_STORE);}
 else{
  /* Workbench waits for its message; the seglist must stay until the program has returned. */
  WaitPort(&me->pr_MsgPort);struct Message *start=GetMsg(&me->pr_MsgPort);
  Forbid();if(start)ReplyMsg(start);
 }
}
static void main_stack_entry(struct ExecBase *SysBase) {
 struct Task *me=FindTask(NULL);
 if((IPTR)me->tc_SPUpper-(IPTR)me->tc_SPLower>=MAIN_STACK_BYTES){___startup_entries_next(SysBase);return;}
 UBYTE *stack=(UBYTE *)AllocMem(MAIN_STACK_BYTES,MEMF_ANY);
 if(!stack){main_stack_refused((struct Process *)me,SysBase);return;}
 struct StackSwapStruct swap;struct StackSwapArgs args;
 swap.stk_Lower=stack;swap.stk_Upper=stack+MAIN_STACK_BYTES;swap.stk_Pointer=stack+MAIN_STACK_BYTES;
 args.Args[0]=(IPTR)SysBase;for(size_t i=1;i<8;i++)args.Args[i]=0;
 NewStackSwap(&swap,(APTR)___startup_entries_next,&args);
 FreeMem(stack,MAIN_STACK_BYTES);
}
ADD2SET(main_stack_entry,PROGRAM_ENTRIES,-59);
extern int rust_sdk_main(void);
int main(int argc,char **argv) {
#ifdef AMI_SDK_TESTING
 if(!(argc>1 && !strcmp(argv[1],"missing-window")))ami_test_bind_diagnostics(&ami_sdk_diagnostic_depth);
 initial_signal_mask=current_task()->tc_SigAlloc;
 if(argc>1 && (!strcmp(argv[1],"startup-fail")||!strcmp(argv[1],"fault13")))sdk_test_fault(13,1);
 if(argc>1 && !strcmp(argv[1],"startup-slot"))sdk_test_fault(9,1);
 if(argc>1 && !strcmp(argv[1],"diag-direct"))diagnostic_probe=1;
 if(argc>1 && !strcmp(argv[1],"diag-malloc"))diagnostic_probe=2;
 if(argc>1 && !strcmp(argv[1],"diag-pool"))diagnostic_probe=3;
#endif
 int result=sdk_begin(argc,argv);if(result){
#ifdef AMI_SDK_TESTING
 ami_test_phase(4);
 if(test_report_ledgers())return 20;
#endif
 return result;
 }
#ifdef AMI_SDK_TESTING
 if(diagnostic_probe==3){diagnostic_pool=CreatePool(MEMF_ANY,4096,1024);if(!diagnostic_pool)return 20;}
#endif
#ifdef AMI_SDK_TESTING
 ami_test_phase(3);
 if(diagnostic_probe)ami_test_measurement_expected(diagnostic_probe);
 /* Bounded qualification controls exercise the actual argument/owner/cap
    branches without creating a foreign task or exhausting global memory. */
 struct Library copied_header=SysBase->LibNode;
 int compatibility_ok=compatible_exec(&copied_header);
 copied_header.lib_Version=50;compatibility_ok=compatibility_ok && !compatible_exec(&copied_header);
 copied_header.lib_Version=51;copied_header.lib_NegSize=169*LIB_VECTSIZE-1;
 compatibility_ok=compatibility_ok && !compatible_exec(&copied_header);
 copied_header=DOSBase->dl_lib;compatibility_ok=compatibility_ok && compatible_dos(&copied_header);
 copied_header.lib_Version=49;compatibility_ok=compatibility_ok && !compatible_dos(&copied_header);
 copied_header.lib_Version=50;copied_header.lib_NegSize=77*LIB_VECTSIZE-1;
 compatibility_ok=compatibility_ok && !compatible_dos(&copied_header);
 sdk_diagnostic((const uint8_t *)"[m1-counter] compatibility",26,compatibility_ok);
 char argument_bytes[4097];char *argument_rows[33];
 memset(argument_bytes,'x',sizeof(argument_bytes));argument_bytes[4095]=0;
 for(size_t i=0;i<33;i++)argument_rows[i]=(char *)"";
 int argument_ok=argument_gate(33,argument_rows)==0 && argument_gate(0,argument_rows)==10 && argument_gate(1,NULL)==10;
 argument_rows[0]=argument_bytes;argument_ok=argument_ok && argument_gate(1,argument_rows)==0;
 argument_rows[32]=NULL;argument_ok=argument_ok && argument_gate(33,argument_rows)==10 && argument_gate(32,argument_rows)==0;
 uint64_t saved_backend_errors=backend_errors;
 /* Checker copy only: no fake pointer is passed to an OS release. */
 backend_acquire(1,UINTPTR_MAX,64);
 int release_once=backend_release(1,UINTPTR_MAX,64);
 int duplicate_refused=!backend_release(1,UINTPTR_MAX,64) && backend_errors==saved_backend_errors+1;
 backend_errors=saved_backend_errors;
 int allocation_checkers_ok=release_once && duplicate_refused;
 sdk_diagnostic((const uint8_t *)"[m1-counter] allocation-checkers",32,allocation_checkers_ok);
 size_t before_charge=stats.backing_charge;uint64_t before_live=backend_live();
 stats.backing_charge=SIZE_MAX;void *overflow_probe=sdk_alloc(64,4096);
 int charge_overflow_ok=!overflow_probe && stats.backing_charge==SIZE_MAX && backend_live()==before_live;
 if(overflow_probe)sdk_dealloc(overflow_probe,64,4096);
 stats.backing_charge=before_charge;
 struct Task *saved_owner=owner;owner=(struct Task *)((uintptr_t)owner^1);
 SdkError owner_error;uint64_t owner_out=0;unsigned owner_calls=0;
 int owner_ok=sdk_callback(context_key,counter_callback,&owner_calls,0,&owner_out,&owner_error)==-1 && owner_error.kind==4 && !owner_calls && sdk_context()==0;
 owner=saved_owner;
 sdk_diagnostic((const uint8_t *)"[m1-counter] arguments",22,argument_ok);
 sdk_diagnostic((const uint8_t *)"[m1-counter] charge-overflow",sizeof("[m1-counter] charge-overflow")-1,charge_overflow_ok);
 sdk_diagnostic((const uint8_t *)"[m1-counter] task-owner",23,owner_ok);
 if(!argument_ok || !charge_overflow_ok || !owner_ok || !compatibility_ok || !allocation_checkers_ok){int closed=sdk_end();(void)closed;return 20;}
#ifndef AMI_RUST_ABI11
 /* The stack instrument belongs to the ABI-v1 entry, which checks the 128 KiB stack. */
 if(argc>1 && !strcmp(argv[1],"calibrate") && ami_stack_calibrate()){int failed_cleanup=sdk_end();(void)failed_cleanup;return 20;}
#endif
 if(argc>1 && !strcmp(argv[1],"cleanup-secondary")){sdk_test_fault(5,1);secondary_on_diagnostic=1;}
#endif
 result=rust_sdk_main();int closed=sdk_end();

 if(closed || fatal_started)return 20;
 /* A thread that asked to end the program (process::exit, or a panic: 20) gives the code when the
    main task itself ended normally. */
 if(result==0 && thread_exit_code_set)return thread_exit_code;
 return result==0||result==10||result==20?result:20;
}
