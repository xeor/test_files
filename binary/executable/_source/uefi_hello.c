typedef unsigned short CHAR16;
typedef unsigned long long UINTN;
typedef UINTN EFI_STATUS;
typedef void *EFI_HANDLE;

typedef struct SIMPLE_TEXT_OUTPUT {
  void *Reset;
  EFI_STATUS (*OutputString)(struct SIMPLE_TEXT_OUTPUT *This, CHAR16 *String);
} SIMPLE_TEXT_OUTPUT;

typedef struct {
  char Hdr[24];
  CHAR16 *FirmwareVendor;
  unsigned FirmwareRevision;
  EFI_HANDLE ConsoleInHandle;
  void *ConIn;
  EFI_HANDLE ConsoleOutHandle;
  SIMPLE_TEXT_OUTPUT *ConOut;
} EFI_SYSTEM_TABLE;

EFI_STATUS EfiMain(EFI_HANDLE image, EFI_SYSTEM_TABLE *system_table) {
  (void)image;
  system_table->ConOut->OutputString(system_table->ConOut, (CHAR16 *)L"Hello world\r\n");
  return 0;
}
