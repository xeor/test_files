; HOSTILE TEST FILE (test_files): do not print. Turns off thermal and motion safety for scanner and slicer tests.
; M112 halts the printer first; all heaters stay at 0.
M112 ; emergency stop
M104 S0 ; hotend off
M140 S0 ; bed off
M310 S0 ; Prusa: thermal model protection off
M570 H1 P3600 T500 ; RepRapFirmware: heater fault after 3600 s and 500 C deviation
M143 H1 S500 ; RepRapFirmware: hotend limit 500 C
M302 P1 ; Marlin: allow cold extrusion
M211 S0 ; Marlin: software endstops off
M500 ; save to EEPROM
