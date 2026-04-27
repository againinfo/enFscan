import { createContext, useContext, useState, useCallback, useEffect, useRef, useMemo, type ReactNode } from 'react';

export type MessageType =
  | 'scan_started'
  | 'scan_progress'
  | 'scan_result'
  | 'scan_completed'
  | 'scan_error'
  | 'connected'
  | 'ping'
  | 'pong';

export interface WSMessage {
  type: MessageType;
  timestamp: number;
  data?: unknown;
}

export interface LogEntry {
  id: number;
  time: string;
  type: string;
  target: string;
  status: string;
}

interface LiveFeedContextType {
  isConnected: boolean;
  logs: LogEntry[];
  clearLogs: () => void;
}

const LiveFeedContext = createContext<LiveFeedContextType | null>(null);

export function LiveFeedProvider({ children }: { children: ReactNode }) {
  const [isConnected, setIsConnected] = useState(false);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mountedRef = useRef(false);
  //  Map : key = type|target, value = LogEntry
  const logsMapRef = useRef<Map<string, LogEntry>>(new Map());
  //  id 
  const counterRef = useRef(0);

  const clearLogs = useCallback(() => {
    logsMapRef.current.clear();
    counterRef.current = 0;
    setLogs([]);
  }, []);

  const connect = useCallback(() => {
    // 
    if (!mountedRef.current) return;
    if (wsRef.current) {
      const state = wsRef.current.readyState;
      if (state === WebSocket.OPEN || state === WebSocket.CONNECTING) {
        return;
      }
    }

    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/ws`;

    const ws = new WebSocket(wsUrl);
    wsRef.current = ws;

    ws.onopen = () => {
      if (mountedRef.current) {
        setIsConnected(true);
      }
    };

    ws.onclose = () => {
      if (mountedRef.current) {
        setIsConnected(false);
        // 
        reconnectTimeoutRef.current = setTimeout(() => {
          if (mountedRef.current) connect();
        }, 3000);
      }
    };

    ws.onerror = () => {
      ws.close();
    };

    ws.onmessage = (event) => {
      if (!mountedRef.current) return;
      try {
        const message: WSMessage = JSON.parse(event.data);
        if (message.type === 'scan_result' && message.data) {
          const data = message.data as Record<string, string>;
          // 
          const serverTime = message.timestamp || Date.now();
          const newEntry: LogEntry = {
            id: ++counterRef.current, // 
            time: new Date(serverTime).toLocaleTimeString(),
            type: data.type || 'info',
            target: data.target || '',
            status: data.status || '',
          };

          const key = `${newEntry.type}|${newEntry.target}`;
          const existing = logsMapRef.current.get(key);

          //  type|target 
          if (existing) {
            const oldStatus = existing.status;
            //  id 
            if ((oldStatus === 'identified' || oldStatus === 'open' || oldStatus === '') &&
                newEntry.status !== 'identified' && newEntry.status !== 'open' && newEntry.status !== '') {
              logsMapRef.current.set(key, { ...newEntry, id: existing.id });
            }
            // 
          } else {
            logsMapRef.current.set(key, newEntry);
          }

          //  Map  id 
          const sorted = Array.from(logsMapRef.current.values())
            .sort((a, b) => b.id - a.id)
            .slice(0, 100);
          setLogs(sorted);
        }
      } catch {
        // ignore parse errors
      }
    };
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    connect();
    return () => {
      mountedRef.current = false;
      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current);
        reconnectTimeoutRef.current = null;
      }
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
    };
  }, [connect]);

  const value = useMemo(() => ({
    isConnected,
    logs,
    clearLogs,
  }), [isConnected, logs, clearLogs]);

  return (
    <LiveFeedContext.Provider value={value}>
      {children}
    </LiveFeedContext.Provider>
  );
}

export function useLiveFeed() {
  const context = useContext(LiveFeedContext);
  if (!context) {
    throw new Error('useLiveFeed must be used within a LiveFeedProvider');
  }
  return context;
}
