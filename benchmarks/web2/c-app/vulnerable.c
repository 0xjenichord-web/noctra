#include <stdio.h>
#include <string.h>

void process_user_input(char *input) {
    char buffer[50];
    // ❌ VULNERABLE: Unsafe string copy, prone to buffer overflow
    strcpy(buffer, input);
    printf("Processed: %s\n", buffer);
}

int main() {
    char *malicious_input = "A very long string that will definitely overflow the 50-byte buffer...";
    process_user_input(malicious_input);
    return 0;
}
