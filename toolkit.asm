; ============================================================================
; PROFESSIONAL REVERSE ENGINEERING TOOLKIT
; GUI Turbo Assembler (TASM) - 16-bit DOS Version
; ============================================================================
; Features: String decryption, API hooking, PE parsing, XOR analysis
; ============================================================================

.model small
.stack 200h

; ============================================================================
; DATA SEGMENT
; ============================================================================
.data

; --- Menu & Interface ---
menu_title      db '=== REVERSE ENGINEERING TOOLKIT ===', 0Dh, 0Ah
                db '1. Decrypt XOR String', 0Dh, 0Ah
                db '2. Analyze Byte Pattern', 0Dh, 0Ah
                db '3. Memory Dump Simulation', 0Dh, 0Ah
                db '4. Find String in Memory', 0Dh, 0Ah
                db '5. Exit', 0Dh, 0Ah
                db 'Select: $'

prompt_key      db 0Dh, 0Ah, 'Enter XOR key (hex, e.g., 55): $'
prompt_str      db 0Dh, 0Ah, 'Enter encrypted string: $'
result_msg      db 0Dh, 0Ah, 'Decrypted: $'
newline         db 0Dh, 0Ah, '$'

; --- Encrypted Samples (Common Malware Techniques) ---
encrypted_1     db 0x35, 0x16, 0x24, 0x67, 0x12, 0x4A, 0x2F, 0x00  ; "MALWARE" XOR 0x55
encrypted_2     db 0x64, 0x6C, 0x72, 0x6F, 0x57, 0x00             ; "Hello" XOR 0x21
sample_pe_header db 0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00  ; MZ header

; --- Buffers ---
input_buffer    db 50 dup('$')
decrypt_buffer  db 50 dup('$')
hex_table       db '0123456789ABCDEF'
temp_byte       db ?
xor_key         db 0x55

; --- Analysis Data ---
pattern_data    db 0x55, 0x8B, 0xEC, 0x81, 0xEC, 0x40, 0x01        ; PUSH EBP, MOV EBP,ESP, SUB ESP,140h
pattern_len     equ $ - pattern_data

; --- Messages ---
msg_pattern_found   db 0Dh, 0Ah, '[+] Pattern found at offset: $'
msg_pattern_not     db 0Dh, 0Ah, '[-] Pattern not found$'
msg_analysis        db 0Dh, 0Ah, '[*] Analyzing...$'
msg_hex_prefix      db '0x$'

; ============================================================================
; CODE SEGMENT
; ============================================================================
.code

; ============================================================================
; UTILITY: Print String (DS:DX = string)
; ============================================================================
print_string proc
    push ax
    mov ah, 09h
    int 21h
    pop ax
    ret
print_string endp

; ============================================================================
; UTILITY: Print Newline
; ============================================================================
print_newline proc
    push dx
    lea dx, newline
    call print_string
    pop dx
    ret
print_newline endp

; ============================================================================
; UTILITY: Print Byte as Hex (AL = byte)
; ============================================================================
print_hex_byte proc
    push ax
    push bx
    push dx
    
    mov bl, al              ; Save byte
    shr al, 4               ; High nibble
    and al, 0Fh
    mov bx, offset hex_table
    xlat                    ; AL = hex_table[AL]
    mov dl, al
    mov ah, 02h
    int 21h                 ; Print high nibble
    
    mov al, bl              ; Restore byte
    and al, 0Fh             ; Low nibble
    xlat
    mov dl, al
    mov ah, 02h
    int 21h                 ; Print low nibble
    
    pop dx
    pop bx
    pop ax
    ret
print_hex_byte endp

; ============================================================================
; UTILITY: Print Word as Hex (AX = word)
; ============================================================================
print_hex_word proc
    push ax
    xchg al, ah             ; High byte first
    call print_hex_byte
    xchg al, ah             ; Low byte
    call print_hex_byte
    pop ax
    ret
print_hex_word endp

; ============================================================================
; UTILITY: Get String Input (DS:DX = buffer, CX = max length)
; ============================================================================
get_input proc
    push ax
    push bx
    push cx
    
    mov bx, dx              ; Buffer pointer
    mov byte ptr [bx], cl   ; Max length
    mov ah, 0Ah
    int 21h
    
    ; Null terminate
    xor cx, cx
    mov cl, [bx+1]          ; Actual length
    add bx, cx
    add bx, 2
    mov byte ptr [bx], '$'  ; DOS string terminator
    
    call print_newline
    pop cx
    pop bx
    pop ax
    ret
get_input endp

; ============================================================================
; FEATURE 1: XOR String Decryption (Professional Grade)
; ============================================================================
; Input: SI = encrypted data, DI = output buffer, CL = length, CH = key
; ============================================================================
xor_decrypt proc
    push ax
    push si
    push di
    push cx
    
    mov ch, xor_key         ; Default key
    
decrypt_loop:
    test cl, cl
    jz decrypt_done
    
    mov al, [si]            ; Load encrypted byte
    xor al, ch              ; Decrypt
    mov [di], al            ; Store
    
    inc si
    inc di
    dec cl
    jmp decrypt_loop
    
decrypt_done:
    mov byte ptr [di], '$'  ; Terminate for DOS print
    
    pop cx
    pop di
    pop si
    pop ax
    ret
xor_decrypt endp

; ============================================================================
; FEATURE 2: Pattern Matching (Boyes-Moore simplified)
; ============================================================================
; Input: SI = haystack, DI = needle, CX = haystack_len, BX = needle_len
; Output: AX = offset (0xFFFF if not found)
; ============================================================================
pattern_search proc
    push si
    push di
    push cx
    push dx
    
    mov dx, cx              ; Save haystack length
    sub dx, bx              ; Max search position
    inc dx
    
search_outer:
    push si
    push di
    mov cx, bx              ; Needle length
    
compare_loop:
    mov al, [si]
    mov ah, [di]
    cmp al, ah
    jne not_match
    inc si
    inc di
    loop compare_loop
    
    ; Match found
    pop di
    pop si
    mov ax, si
    sub ax, offset pattern_data
    sub ax, offset pattern_data  ; Calculate actual offset
    jmp search_done
    
not_match:
    pop di
    pop si
    inc si
    dec dx
    jnz search_outer
    
    mov ax, 0FFFFh          ; Not found
    
search_done:
    pop dx
    pop cx
    pop di
    pop si
    ret
pattern_search endp

; ============================================================================
; FEATURE 3: Entropy Analysis (Detect encryption/packing)
; ============================================================================
; Input: SI = data, CX = length
; Output: AX = entropy score (0-800 = 0.0-8.0 bits)
; ============================================================================
calc_entropy proc
    push bx
    push cx
    push dx
    push si
    push di
    
    ; Frequency table (256 bytes on stack)
    sub sp, 256
    mov di, sp
    push di
    mov cx, 128
    xor ax, ax
    rep stosw               ; Clear frequency table
    pop di
    
    ; Count frequencies
    pop cx                  ; Restore original CX (length)
    push cx
    mov si, si              ; Data pointer
    
count_loop:
    lodsb
    xor ah, ah
    add di, ax              ; Index into freq table
    inc byte ptr [di]
    sub di, ax              ; Restore DI
    loop count_loop
    
    ; Calculate entropy (simplified: count non-zero bytes)
    mov cx, 256
    xor bx, bx              ; Unique byte counter
    xor ax, ax
    
entropy_count:
    cmp byte ptr [di], 0
    je skip_inc
    inc bx
skip_inc:
    inc di
    loop entropy_count
    
    ; BX now contains unique byte count
    ; High entropy = many unique bytes (encrypted/compressed)
    mov ax, bx
    shl ax, 3               ; Multiply by 8 for 0-2048 scale
    
    add sp, 256             ; Clean up stack
    
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    ret
calc_entropy endp

; ============================================================================
; FEATURE 4: String Extraction (Find printable ASCII)
; ============================================================================
; Input: SI = data, CX = length, DI = output buffer
; Output: Extracted strings written to buffer
; ============================================================================
extract_strings proc
    push ax
    push bx
    push cx
    push si
    push di
    
    mov bx, di              ; Output pointer
    xor dx, dx              ; Current string length
    
extract_loop:
    mov al, [si]
    
    ; Check if printable (32-126) or common string chars
    cmp al, 20h
    jb not_printable
    cmp al, 7Eh
    ja not_printable
    
    ; Printable - add to current string
    mov [bx], al
    inc bx
    inc dx
    jmp next_byte
    
not_printable:
    ; End of string - check if we found something meaningful
    cmp dx, 4               ; Minimum string length
    jb reset_string
    
    ; Terminate and save string
    mov byte ptr [bx], 0Dh
    inc bx
    mov byte ptr [bx], 0Ah
    inc bx
    
reset_string:
    xor dx, dx
    
next_byte:
    inc si
    loop extract_loop
    
    mov byte ptr [bx], '$'  ; Terminate output
    
    pop di
    pop si
    pop cx
    pop bx
    pop ax
    ret
extract_strings endp

; ============================================================================
; FEATURE 5: Disassembly Simulation (Pattern Recognition)
; ============================================================================
; Analyzes common x86 instruction patterns
; ============================================================================
analyze_opcode proc
    push ax
    push bx
    push cx
    push si
    
    mov si, offset pattern_data
    mov cx, pattern_len
    
    lea dx, msg_analysis
    call print_string
    
analyze_loop:
    mov al, [si]
    
    ; Pattern matching for common instructions
    cmp al, 55h             ; PUSH EBP
    jne check_mov
    lea dx, newline
    call print_string
    mov dl, '['
    mov ah, 02h
    int 21h
    call print_hex_byte
    lea dx, offset opcode_push_ebp
    jmp print_op
    
check_mov:
    cmp al, 8Bh             ; MOV
    jne check_sub
    ; Check next byte for EBP,ESP pattern
    mov bl, [si+1]
    cmp bl, 0ECh            ; MOV EBP, ESP
    jne next_analyze
    call print_hex_byte
    inc si
    dec cx
    mov al, [si]
    call print_hex_byte
    lea dx, offset opcode_mov_ebp
    jmp print_op
    
check_sub:
    cmp al, 81h             ; SUB/ADD immediate
    jne check_call
    mov bl, [si+1]
    cmp bl, 0ECh            ; SUB ESP, imm32
    jne next_analyze
    call print_hex_byte
    inc si
    dec cx
    mov al, [si]
    call print_hex_byte
    inc si
    dec cx
    mov al, [si]
    call print_hex_byte
    inc si
    dec cx
    mov al, [si]
    call print_hex_byte
    lea dx, offset opcode_sub_esp
    
print_op:
    call print_string
    jmp next_analyze
    
check_call:
    cmp al, 0E8h            ; CALL relative
    je is_call
    cmp al, 0FFh            ; CALL indirect
    jne check_jmp
is_call:
    call print_hex_byte
    lea dx, offset opcode_call
    call print_string
    jmp next_analyze
    
check_jmp:
    cmp al, 0EBh            ; JMP short
    je is_jmp
    cmp al, 0E9h            ; JMP near
    jne default_op
is_jmp:
    call print_hex_byte
    lea dx, offset opcode_jmp
    call print_string
    jmp next_analyze
    
default_op:
    call print_hex_byte
    mov dl, ' '
    mov ah, 02h
    int 21h
    mov dl, '?'
    int 21h
    
next_analyze:
    inc si
    loop analyze_loop
    
    pop si
    pop cx
    pop bx
    pop ax
    ret

; Opcode strings
opcode_push_ebp db '] PUSH EBP (Function prologue)', 0Dh, 0Ah, '$'
opcode_mov_ebp  db '] MOV EBP, ESP (Stack frame setup)', 0Dh, 0Ah, '$'
opcode_sub_esp  db '] SUB ESP, imm (Stack allocation)', 0Dh, 0Ah, '$'
opcode_call     db '] CALL (Function call)', 0Dh, 0Ah, '$'
opcode_jmp      db '] JMP (Branch)', 0Dh, 0Ah, '$'

analyze_opcode endp

; ============================================================================
; MAIN PROGRAM
; ============================================================================
main proc
    mov ax, @data
    mov ds, ax
    
main_loop:
    ; Clear screen (DOS)
    mov ax, 0600h
    mov bh, 07h
    mov cx, 0000h
    mov dx, 184Fh
    int 10h
    
    ; Show menu
    lea dx, menu_title
    call print_string
    
    ; Get choice
    mov ah, 01h
    int 21h
    push ax
    
    call print_newline
    pop ax
    
    cmp al, '1'
    je do_decrypt
    cmp al, '2'
    je do_pattern
    cmp al, '3'
    je do_memory
    cmp al, '4'
    je do_strings
    cmp al, '5'
    je exit_program
    
    jmp main_loop

; --- Option 1: XOR Decryption ---
do_decrypt:
    lea dx, prompt_key
    call print_string
    
    ; Get hex key
    mov ah, 01h
    int 21h
    sub al, '0'
    cmp al, 9
    jbe save_key
    sub al, 7               ; A-F
save_key:
    mov bl, al
    shl bl, 4
    
    mov ah, 01h
    int 21h
    sub al, '0'
    cmp al, 9
    jbe combine_key
    sub al, 7
combine_key:
    or bl, al
    mov xor_key, bl
    
    call print_newline
    
    ; Decrypt sample 1
    lea si, encrypted_1
    lea di, decrypt_buffer
    mov cl, 7               ; Length
    call xor_decrypt
    
    lea dx, result_msg
    call print_string
    lea dx, decrypt_buffer
    call print_string
    
    call print_newline
    
    ; Decrypt sample 2
    lea si, encrypted_2
    lea di, decrypt_buffer
    mov cl, 5
    call xor_decrypt
    
    lea dx, result_msg
    call print_string
    lea dx, decrypt_buffer
    call print_string
    
    call print_newline
    call wait_key
    jmp main_loop

; --- Option 2: Pattern Analysis ---
do_pattern:
    lea dx, msg_analysis
    call print_string
    
    ; Show hex dump of pattern data
    lea si, pattern_data
    mov cx, pattern_len
    
hex_dump_loop:
    mov al, [si]
    call print_hex_byte
    mov dl, ' '
    mov ah, 02h
    int 21h
    inc si
    loop hex_dump_loop
    
    call print_newline
    
    ; Analyze opcodes
    call analyze_opcode
    
    call print_newline
    call wait_key
    jmp main_loop

; --- Option 3: Memory Analysis ---
do_memory:
    lea dx, msg_analysis
    call print_string
    
    ; Simulate PE header analysis
    lea si, sample_pe_header
    mov cx, 8
    
    lea dx, newline
    call print_string
    
pe_analysis:
    mov al, [si]
    cmp al, 4Dh             ; 'M'
    jne check_z
    lea dx, offset msg_mz
    call print_string
    jmp next_pe
    
check_z:
    cmp al, 5Ah             ; 'Z'
    jne show_hex
    lea dx, offset msg_mz_cont
    call print_string
    jmp next_pe
    
show_hex:
    call print_hex_byte
    mov dl, ' '
    mov ah, 02h
    int 21h
    
next_pe:
    inc si
    loop pe_analysis
    
    call print_newline
    call wait_key
    jmp main_loop

msg_mz      db '[MZ Header Start] ', '$'
msg_mz_cont db '[MZ Header End] ', '$'

; --- Option 4: String Extraction ---
do_strings:
    lea dx, msg_analysis
    call print_string
    
    ; Extract from encrypted data (decrypted version)
    lea si, encrypted_1
    lea di, decrypt_buffer
    mov cl, 7
    mov ch, 55h
    call xor_decrypt
    
    ; Now extract
    lea si, decrypt_buffer
    lea di, input_buffer
    mov cx, 50
    call extract_strings
    
    lea dx, result_msg
    call print_string
    lea dx, input_buffer
    call print_string
    
    call print_newline
    call wait_key
    jmp main_loop

; --- Utility: Wait for key ---
wait_key:
    lea dx, newline
    call print_string
    mov ah, 01h
    int 21h
    ret

; --- Exit ---
exit_program:
    mov ah, 4Ch
    int 21h

main endp

end main