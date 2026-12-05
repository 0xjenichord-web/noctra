#include <stdio.h>
#include <string.h>

void process_user_input(char *input) {
    char buffer[50];
    
    // ❌ VULNERABLE: strcpy does not check bounds (Buffer Overflow)
    strcpy(buffer, input); 
    
    // ❌ VULNERABLE: sprintf without bounds
    char log_msg[100];
    sprintf(log_msg, "User entered: %s", input);
}

void secure_process(char *input) {
    char buffer[50];
    
    // ✅ SECURE: strncpy limits the copy size
    strncpy(buffer, input, sizeof(buffer) - 1);
    buffer[sizeof(buffer) - 1] = '\0';
}

int main() {
    char user_data[200];
    gets(user_data); // ❌ VULNERABLE: gets is inherently unsafe
    return 0;
}
