/* Pre-parser gate. Keep the leading startup trampoline free of data access;
   native preflight lives in regular .text, before immutable SDK startup. */
#include <exec/execbase.h>
#include <exec/tasks.h>
#include <dos/dosextens.h>
#include <proto/exec.h>
#include <proto/dos.h>
#include <dos/dos.h>
#include <aros/asmcall.h>
#include <aros/startup.h>
#include "sdk.h"
#include "compatibility-gates.h"
#include "stack-probe.h"
/* The qualification build for ABI-v1 measures the stack it is started with, which must be 128 KiB. */
#if defined(AMI_SDK_TESTING) && !defined(AMI_RUST_ABI11)
#define MEASURE_STACK 1
#endif
extern SIPTR ami_sdk_startup_entry(STRPTR,ULONG,struct ExecBase *);
/* A resident program keeps its segments between two starts, and with them every variable. Each start
   must find the variables as the file has them: the C library, std and the program itself keep
   pointers there to memory that the end of a run has freed. native/restart.ld collects all variables
   of the program in .data and .bss and reserves room for a copy of .data. The first start fills the
   copy, every later one writes it back and clears .bss. */
extern char ami_data_start[] __attribute__((weak)),ami_data_end[] __attribute__((weak));
extern char ami_bss_start[] __attribute__((weak)),ami_bss_end[] __attribute__((weak));
extern char ami_data_copy[] __attribute__((weak));
/* These two belong to the segments, not to one run, so they are in neither section. */
static volatile int running __attribute__((section(".ami.restart")))=0;
static volatile int data_copied __attribute__((section(".ami.restart")))=0;
/* Two starts at a time would share the variables. Called before the second one has written any. */
static int claim_segments(struct ExecBase *sysBase) {
 struct ExecBase *SysBase=sysBase;
 Forbid();int free=!running;if(free)running=1;Permit();
 return free;
}
static void restore_variables(void) {
 /* volatile: no call to a C library that is not open yet. */
 volatile char *data=ami_data_start,*copy=ami_data_copy,*bss=ami_bss_start;
 size_t data_size=(size_t)(ami_data_end-ami_data_start),bss_size=(size_t)(ami_bss_end-ami_bss_start);
 if(!data_copied){for(size_t i=0;i<data_size;i++)copy[i]=data[i];data_copied=1;return;}
 for(size_t i=0;i<data_size;i++)data[i]=copy[i];
 for(size_t i=0;i<bss_size;i++)bss[i]=0;
}
/* To the output of the shell, or to the debug output for a start without one. */
static SIPTR refuse_second_start(struct ExecBase *sysBase) {
 static const char text[]="This program is resident and still running. Start it again when it has ended.\n";
 struct ExecBase *SysBase=sysBase;
 struct Process *me=(struct Process *)FindTask(NULL);
 struct DosLibrary *DOSBase=(struct DosLibrary *)OpenLibrary((CONST_STRPTR)"dos.library",0);
 int written=0;
 if(DOSBase && compatible_dos(&DOSBase->dl_lib) && me->pr_Task.tc_Node.ln_Type==NT_PROCESS){
  BPTR out=me->pr_CLI?Output():BNULL;
  written=out && Write(out,(APTR)text,sizeof(text)-1)==(LONG)(sizeof(text)-1);
  SetIoErr(ERROR_OBJECT_IN_USE);
 }
 if(!written)for(size_t i=0;i<sizeof(text)-1;i++)RawPutChar(text[i]);
 if(DOSBase)CloseLibrary((struct Library *)DOSBase);
 return 20;
}
static SIPTR __attribute__((noinline)) run(STRPTR argstr,ULONG argsize,struct ExecBase *sysBase) {
 SysBase=sysBase;
#ifdef MEASURE_STACK
 struct Task *self=FindTask(NULL);
 if(!self || ami_stack_prepare(self))return 20;
#endif
 if(argsize>4096 || (argsize && !argstr))return 10;
 /* Stock startup/stdio use DOS before sdk_begin. Open at zero minimum, inspect
    the header, then close this preflight ref on both success and refusal. */
 SysBase=sysBase;
 struct Library *dos=OpenLibrary((CONST_STRPTR)"dos.library",0);
 if(!dos)return 20;
 int compatible=compatible_dos(dos);
 CloseLibrary(dos);
 if(!compatible)return 20;
 SIPTR result=ami_sdk_startup_entry(argstr,argsize,sysBase);
#ifdef MEASURE_STACK
 if(ami_stack_finish())return 20;
#endif
 return result;
}
static SIPTR __attribute__((noinline)) entry_body(STRPTR argstr,ULONG argsize,struct ExecBase *sysBase) {
 if(!sysBase || !compatible_exec(&sysBase->LibNode))return 20;
 if(!claim_segments(sysBase))return refuse_second_start(sysBase);
 restore_variables();
 /* Every way out of the program, sdk_fatal included, returns through the startup code. */
 SIPTR result=run(argstr,argsize,sysBase);
 running=0;
 return result;
}
__startup AROS_PROCH(__startup_entry,argstr,argsize,sysBase) {
 AROS_PROCFUNC_INIT
 return entry_body(argstr,argsize,sysBase);
 AROS_PROCFUNC_EXIT
}
