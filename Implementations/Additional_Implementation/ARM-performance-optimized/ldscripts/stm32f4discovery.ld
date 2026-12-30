EXTERN(vector_table)
ENTRY(reset_handler)
MEMORY
{
 ram (rwx) : ORIGIN = 0x20000000, LENGTH = 112K
 ram2 (rwx) : ORIGIN = 0x2001c000, LENGTH = 16K
 rom (rx) : ORIGIN = 0x08000000, LENGTH = 1024K
 ccm (rwx) : ORIGIN = 0x10000000, LENGTH = 64K
}
SECTIONS
{
 .text : {
  *(.vectors)
  *(.text*)
  . = ALIGN(4);
  *(.rodata*)
  . = ALIGN(4);
 } >rom
 .preinit_array : {
  . = ALIGN(4);
  __preinit_array_start = .;
  KEEP (*(.preinit_array))
  __preinit_array_end = .;
 } >rom
 .init_array : {
  . = ALIGN(4);
  __init_array_start = .;
  KEEP (*(SORT(.init_array.*)))
  KEEP (*(.init_array))
  __init_array_end = .;
 } >rom
 .fini_array : {
  . = ALIGN(4);
  __fini_array_start = .;
  KEEP (*(.fini_array))
  KEEP (*(SORT(.fini_array.*)))
  __fini_array_end = .;
 } >rom
 .ARM.extab : {
  *(.ARM.extab*)
 } >rom
 .ARM.exidx : {
  __exidx_start = .;
  *(.ARM.exidx*)
  __exidx_end = .;
 } >rom
 . = ALIGN(4);
 _etext = .;
 .data : {
  _data = .;
  *(.data*)
  . = ALIGN(4);
  _edata = .;
 } >ram AT >rom
 _data_loadaddr = LOADADDR(.data);
 /* Reserve main SRAM for the stack. The two private keys and the four
    individual messages occupy about 25 KiB in C512. Match the guarded
    test buffers as well as the plain buffers before the general .bss rule.
    These buffers are written before use, since CCM is not zeroed at reset. */
 .ccm (NOLOAD) : {
  *(.ccmram*)
  *(.bss.ska_b .bss.skb_b .bss.m1_b .bss.m2_b .bss.m3_b .bss.m4_b)
  *(.bss.ska .bss.skb .bss.m1 .bss.m2 .bss.m3 .bss.m4)
  /* Snapshots for the two-session key reuse test. */
  *(.bss.ska0* .bss.skb0* .bss.pka0* .bss.pkb0*)
  . = ALIGN(8);
 } >ccm
 .bss : {
  *(.bss*)
  *(COMMON)
  . = ALIGN(4);
  _ebss = .;
  end = .;
 } >ram
 .ram2 : {
  *(.ram2*)
  . = ALIGN(4);
 } >ram2
 /DISCARD/ : { *(.eh_frame) }
 . = ALIGN(4);
}
/* Stack top = top of the contiguous SRAM1+SRAM2 block (0x20020000); it grows
   down through the ram2/ram boundary (physically continuous) toward the heap. */
PROVIDE(_stack = ORIGIN(ram2) + LENGTH(ram2));
