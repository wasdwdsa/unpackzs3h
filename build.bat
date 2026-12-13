call "%ProgramFiles%\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars32.bat"
set CFLAGS=/nologo /O2 /MT /EHsc /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /W3
set LDFLAGS= /link /NOLOGO user32.lib lde64.lib
cl %CFLAGS% inject.c %LDFLAGS%
cl %CFLAGS% /LD inject_dll1.c inject_utils.c %LDFLAGS%
cl %CFLAGS% /LD inject_dll2.c inject_utils.c %LDFLAGS%
pause
