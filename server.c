#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/sha.h>

#define PORT 8080
#define BUFFER_SIZE 4096

// Function to generate SHA3-512 hash
void generate_sha3_hash(const unsigned char* input, size_t length, unsigned char* output) {
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    const EVP_MD* algorithm = EVP_sha3_512();
    
    EVP_DigestInit_ex(context, algorithm, NULL);
    EVP_DigestUpdate(context, input, length);
    EVP_DigestFinal_ex(context, output, NULL);
    
    EVP_MD_CTX_free(context);
}

// Convert hash to hexadecimal string
void hash_to_hex_string(const unsigned char* hash, size_t hash_length, char* hex_string) {
    for(size_t i = 0; i < hash_length; i++) {
        sprintf(hex_string + (i * 2), "%02x", hash[i]);
    }
    hex_string[hash_length * 2] = '\0';
}

// Send HTTP response
void send_http_response(int client_socket, const char* content_type, const char* body) {
    char response[BUFFER_SIZE * 2];
    snprintf(response, sizeof(response),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n"
        "%s",
        content_type, strlen(body), body);
    
    send(client_socket, response, strlen(response), 0);
}

// Send HTML file
void send_html_file(int client_socket, const char* filename) {
    FILE* file = fopen(filename, "r");
    if(!file) {
        const char* error = "HTTP/1.1 404 Not Found\r\n\r\nFile not found";
        send(client_socket, error, strlen(error), 0);
        return;
    }
    
    char response[BUFFER_SIZE] = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    send(client_socket, response, strlen(response), 0);
    
    char buffer[BUFFER_SIZE];
    size_t bytes_read;
    while((bytes_read = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        send(client_socket, buffer, bytes_read, 0);
    }
    
    fclose(file);
}

// Handle file upload and hashing
void handle_file_hash(int client_socket, const char* boundary, const char* data, size_t data_length) {
    // Simple multipart form data parsing (for demonstration)
    const char* filename_start = strstr(data, "filename=\"");
    if(!filename_start) {
        send_http_response(client_socket, "text/plain", "Error: No file uploaded");
        return;
    }
    
    filename_start += 10; // Move past "filename=\""
    const char* filename_end = strchr(filename_start, '\"');
    if(!filename_end) {
        send_http_response(client_socket, "text/plain", "Error: Invalid file upload");
        return;
    }
    
    // Find the actual file content
    const char* content_start = strstr(data, "\r\n\r\n");
    if(!content_start) {
        send_http_response(client_socket, "text/plain", "Error: Could not find file content");
        return;
    }
    content_start += 4; // Move past "\r\n\r\n"
    
    // Find the end of the file content
    const char* content_end = strstr(content_start, boundary);
    if(!content_end) {
        content_end = data + data_length;
    }
    
    size_t file_content_length = content_end - content_start;
    
    // Generate SHA3 hash
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_length;
    
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    const EVP_MD* algorithm = EVP_sha3_512();
    
    EVP_DigestInit_ex(context, algorithm, NULL);
    EVP_DigestUpdate(context, content_start, file_content_length);
    EVP_DigestFinal_ex(context, hash, &hash_length);
    EVP_MD_CTX_free(context);
    
    // Convert hash to hex string
    char hex_string[EVP_MAX_MD_SIZE * 2 + 1];
    hash_to_hex_string(hash, hash_length, hex_string);
    
    // Send result
    char result[BUFFER_SIZE];
    snprintf(result, sizeof(result),
        "<html><body>"
        "<h2>SHA3-512 Hash Result</h2>"
        "<div class='result'>"
        "<strong>Hash:</strong> %s<br>"
        "<strong>Length:</strong> %d bytes<br><br>"
        "<em>Note: This hash cannot be reversed. It's a one-way function.</em>"
        "</div>"
        "<a href='/'>Back</a>"
        "</body></html>", 
        hex_string, hash_length);
    
    send_http_response(client_socket, "text/html", result);
}

// Handle text hashing
void handle_text_hash(int client_socket, const char* text) {
    // Generate SHA3 hash
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_length;
    
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    const EVP_MD* algorithm = EVP_sha3_512();
    
    EVP_DigestInit_ex(context, algorithm, NULL);
    EVP_DigestUpdate(context, text, strlen(text));
    EVP_DigestFinal_ex(context, hash, &hash_length);
    EVP_MD_CTX_free(context);
    
    // Convert hash to hex string
    char hex_string[EVP_MAX_MD_SIZE * 2 + 1];
    hash_to_hex_string(hash, hash_length, hex_string);
    
    // Send result
    char result[BUFFER_SIZE];
    snprintf(result, sizeof(result),
        "<html><body>"
        "<h2>SHA3-512 Hash Result</h2>"
        "<div class='result'>"
        "<strong>Original Text:</strong> %s<br>"
        "<strong>Hash:</strong> %s<br>"
        "<strong>Length:</strong> %d bytes<br><br>"
        "<em>Note: This hash cannot be reversed to get the original text.</em>"
        "</div>"
        "<a href='/'>Back</a>"
        "</body></html>", 
        text, hex_string, hash_length);
    
    send_http_response(client_socket, "text/html", result);
}

int main() {
    int server_fd, client_socket;
    struct sockaddr_in address;
    int opt = 1;
    int addrlen = sizeof(address);
    
    // Create socket
    if((server_fd = socket(AF_INET, SOCK_STREAM, 0)) == 0) {
        perror("Socket failed");
        exit(EXIT_FAILURE);
    }
    
    // Set socket options
    if(setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt))) {
        perror("setsockopt failed");
        exit(EXIT_FAILURE);
    }
    
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(PORT);
    
    // Bind socket
    if(bind(server_fd, (struct sockaddr*)&address, sizeof(address)) < 0) {
        perror("Bind failed");
        exit(EXIT_FAILURE);
    }
    
    // Listen
    if(listen(server_fd, 3) < 0) {
        perror("Listen failed");
        exit(EXIT_FAILURE);
    }
    
    printf("SHA3 Hash Server running on http://localhost:%d\n", PORT);
    
    while(1) {
        // Accept connection
        if((client_socket = accept(server_fd, (struct sockaddr*)&address, (socklen_t*)&addrlen)) < 0) {
            perror("Accept failed");
            continue;
        }
        
        char buffer[BUFFER_SIZE] = {0};
        read(client_socket, buffer, BUFFER_SIZE - 1);
        
        // Handle GET request for main page
        if(strstr(buffer, "GET / ") || strstr(buffer, "GET /index.html")) {
            send_html_file(client_socket, "index.html");
        }
        // Handle POST request for file hashing
        else if(strstr(buffer, "POST /hash")) {
            // Find the boundary for multipart form data
            const char* boundary_start = strstr(buffer, "boundary=");
            if(boundary_start) {
                char boundary[100];
                sscanf(boundary_start, "boundary=%99s", boundary);
                handle_file_hash(client_socket, boundary, buffer, strlen(buffer));
            }
        }
        // Handle POST request for text hashing
        else if(strstr(buffer, "POST /hash-text")) {
            // Simple text extraction (for demonstration)
            const char* text_start = strstr(buffer, "text=");
            if(text_start) {
                text_start += 5; // Move past "text="
                char text[BUFFER_SIZE];
                url_decode(text_start, text, BUFFER_SIZE);
                handle_text_hash(client_socket, text);
            }
        }
        else {
            send_html_file(client_socket, "index.html");
        }
        
        close(client_socket);
    }
    
    return 0;
}

// Simple URL decoding function
void url_decode(const char* src, char* dst, size_t dst_size) {
    char a, b;
    size_t i = 0;
    size_t j = 0;
    
    while(src[i] != '\0' && j < dst_size - 1) {
        if(src[i] == '%') {
            if(src[i+1] != '\0' && src[i+2] != '\0') {
                a = src[i+1];
                b = src[i+2];
                
                if(isxdigit(a) && isxdigit(b)) {
                    if(a >= 'a') a -= 'a' - 'A';
                    if(a >= 'A') a -= 'A' - 10;
                    else a -= '0';
                    
                    if(b >= 'a') b -= 'a' - 'A';
                    if(b >= 'A') b -= 'A' - 10;
                    else b -= '0';
                    
                    dst[j++] = 16 * a + b;
                    i += 3;
                    continue;
                }
            }
        } else if(src[i] == '+') {
            dst[j++] = ' ';
            i++;
            continue;
        }
        dst[j++] = src[i++];
    }
    dst[j] = '\0';
}
