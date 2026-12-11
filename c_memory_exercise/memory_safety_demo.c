#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#define MAX_USERNAME_LEN 31
#define MAX_ITEMS 10

int safe_multiply_add(int count, int item_size, int header_size, int *total_out) {
    if (count < 0 || item_size <= 0 || header_size < 0 || total_out == NULL) {
        return 0;
    }
    if (count > (INT_MAX - header_size) / item_size) {
        return 0;
    }
    *total_out = count * item_size + header_size;
    return 1;
}

int main(void) {
    char username[MAX_USERNAME_LEN];
    int scores[MAX_ITEMS] = {10, 20, 30, 40, 50, 60, 70, 80, 90, 100};

    printf("Enter username (max %d chars): ", MAX_USERNAME_LEN - 1);
    if (fgets(username, sizeof(username), stdin) == NULL) {
        printf("Input error.\n");
        return 1;
    }
    username[strcspn(username, "\r\n")] = '\0';

    if (strlen(username) == 0) {
        printf("Username cannot be empty.\n");
        return 1;
    }

    int index = 0;
    printf("Enter score index (0 to %d): ", MAX_ITEMS - 1);
    if (scanf("%d", &index) != 1) {
        printf("Invalid number.\n");
        return 1;
    }

    if (index < 0 || index >= MAX_ITEMS) {
        printf("Index out of bounds! Access blocked safely.\n");
        return 1;
    }

    printf("User: %s | Score[%d]: %d\n", username, index, scores[index]);

    int total_bytes = 0;
    if (safe_multiply_add(100000, 100000, 64, &total_bytes)) {
        char *buffer = (char *)malloc((size_t)total_bytes);
        if (buffer != NULL) {
            memset(buffer, 0, (size_t)total_bytes);
            free(buffer);
            buffer = NULL;
        }
    } else {
        printf("Integer overflow prevented during buffer size calculation.\n");
    }

    return 0;
}

