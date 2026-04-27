/*
 * platform.c - 
 * 
 * 
 */

#include "../include/platform.h"

/*  */
static int platform_initialized = 0;

/*
 * 
 * Windows: Winsock
 * Unix: 
 */
int platform_init(void) {
    if (platform_initialized) {
        return 0;
    }
    
#ifdef PLATFORM_WINDOWS
    WSADATA wsaData;
    int result;
    
    /* Winsock - 2.0Win98 */
    result = WSAStartup(MAKEWORD(2, 0), &wsaData);
    if (result != 0) {
        /* 2.01.1Win95/NT */
        result = WSAStartup(MAKEWORD(1, 1), &wsaData);
        if (result != 0) {
            return -1;
        }
    }
#endif
    
    platform_initialized = 1;
    return 0;
}

/*
 * 
 */
void platform_cleanup(void) {
    if (!platform_initialized) {
        return;
    }
    
#ifdef PLATFORM_WINDOWS
    WSACleanup();
#endif
    
    platform_initialized = 0;
}

/*
 * socket
 * 
 */
int set_socket_timeout(socket_t sock, int timeout_seconds) {
#ifdef PLATFORM_WINDOWS
    DWORD timeout_ms = timeout_seconds * 1000;
    
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, 
                   (char*)&timeout_ms, sizeof(timeout_ms)) != 0) {
        return -1;
    }
    
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, 
                   (char*)&timeout_ms, sizeof(timeout_ms)) != 0) {
        return -1;
    }
#else
    struct timeval tv;
    tv.tv_sec = timeout_seconds;
    tv.tv_usec = 0;
    
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, 
                   (void*)&tv, sizeof(tv)) != 0) {
        return -1;
    }
    
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, 
                   (void*)&tv, sizeof(tv)) != 0) {
        return -1;
    }
#endif
    
    return 0;
}

/*
 * socket
 * 
 */
int make_socket_nonblocking(socket_t sock) {
#ifdef PLATFORM_WINDOWS
    u_long mode = 1;
    return ioctlsocket(sock, FIONBIO, &mode);
#else
    int flags;
    
    flags = fcntl(sock, F_GETFL, 0);
    if (flags == -1) {
        return -1;
    }
    
    flags |= O_NONBLOCK;
    return fcntl(sock, F_SETFL, flags);
#endif
}