/*
 * scanner.c - TCP
 * 
 * 
 */

#include "../include/platform.h"

/*
 * TCP
 * : 1=, 0=, -1=
 */
int tcp_connect_test(const char* host, int port, int timeout) {
    socket_t sock;
    struct sockaddr_in addr;
    int result;
    
    /*  */
    if (!host || port <= 0 || port > 65535) {
        return -1;
    }
    
    /* socket */
    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == INVALID_SOCKET_VALUE) {
        return -1;
    }
    
    /*  */
    if (set_socket_timeout(sock, timeout) != 0) {
        close_socket(sock);
        return -1;
    }
    
    /*  */
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    
    /* IP */
    addr.sin_addr.s_addr = inet_addr(host);
    if (addr.sin_addr.s_addr == INADDR_NONE) {
        /* IP */
        struct hostent* he;
        he = gethostbyname(host);
        if (!he) {
            close_socket(sock);
            return -1;
        }
        memcpy(&addr.sin_addr, he->h_addr_list[0], he->h_length);
    }
    
    /*  */
    result = connect(sock, (struct sockaddr*)&addr, sizeof(addr));
    
    /* socket */
    close_socket(sock);
    
    /*  */
    return (result == 0) ? 1 : 0;
}

/*
 * 
 */
int scan_host_ports(const char* host, const int* ports, int port_count, int timeout) {
    int i;
    int open_count = 0;
    
    if (!host || !ports || port_count <= 0) {
        return 0;
    }
    
    printf("Scanning %s...\n", host);
    
    for (i = 0; i < port_count; i++) {
        int result = tcp_connect_test(host, ports[i], timeout);
        
        if (result == 1) {
            printf("%s:%d open\n", host, ports[i]);
            open_count++;
        } else if (result == -1) {
            /*  */
        }
        
        /*  */
        if ((i + 1) % 100 == 0 || i == port_count - 1) {
            printf("Progress: %d/%d ports scanned\n", i + 1, port_count);
        }
    }
    
    return open_count;
}

/*
 * 
 * : "80", "80,443", "1-1000", "80,443,8000-8080"
 */
int parse_ports(const char* port_str, int* ports, int max_ports) {
    char* str_copy;
    char* token;
    int count = 0;
    
    if (!port_str || !ports || max_ports <= 0) {
        return 0;
    }
    
    /*  */
    str_copy = malloc(strlen(port_str) + 1);
    if (!str_copy) {
        return 0;
    }
    strcpy(str_copy, port_str);
    
    /* strtok */
    token = strtok(str_copy, ",");
    
    while (token && count < max_ports) {
        char* dash = strchr(token, '-');
        
        if (dash) {
            /*  "start-end" */
            int start, end, i;
            *dash = '\0';
            start = atoi(token);
            end = atoi(dash + 1);
            
            if (start > 0 && end > 0 && start <= end && end <= 65535) {
                for (i = start; i <= end && count < max_ports; i++) {
                    ports[count++] = i;
                }
            }
        } else {
            /*  */
            int port = atoi(token);
            if (port > 0 && port <= 65535) {
                ports[count++] = port;
            }
        }
        
        token = strtok(NULL, ",");
    }
    
    free(str_copy);
    return count;
}

/*
 * IP
 * IP
 */
int parse_hosts(const char* host_str, char hosts[][MAX_HOST_LEN], int max_hosts) {
    if (!host_str || !hosts || max_hosts <= 0) {
        return 0;
    }
    
    /*  */
    if (strlen(host_str) < MAX_HOST_LEN) {
        strcpy(hosts[0], host_str);
        return 1;
    }
    
    return 0;
}