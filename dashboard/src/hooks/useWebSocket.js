import { useState, useEffect, useRef, useCallback } from 'react';

export const useWebSocket = (url) => {
  const [lastMessage, setLastMessage] = useState(null);
  const [readyState, setReadyState] = useState(WebSocket.CONNECTING);
  const [error, setError] = useState(null);
  const ws = useRef(null);
  const reconnectAttempts = useRef(0);
  const maxReconnectAttempts = 5;
  const reconnectTimeout = useRef(null);

  const connect = useCallback(() => {
    try {
      // Check if the URL is already absolute
      let wsUrl;
      if (url.startsWith('ws://') || url.startsWith('wss://')) {
        wsUrl = url;
      } else {
        // Get the WebSocket URL from the current location
        const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        wsUrl = `${protocol}//${window.location.host}${url}`;
      }
      
      ws.current = new WebSocket(wsUrl);

      ws.current.onopen = () => {
        setReadyState(WebSocket.OPEN);
        setError(null);
        reconnectAttempts.current = 0;
        console.log('WebSocket connected');
      };

      ws.current.onmessage = (event) => {
        setLastMessage(event);
      };

      ws.current.onclose = (event) => {
        setReadyState(WebSocket.CLOSED);
        
        // Attempt to reconnect if not closed intentionally
        if (!event.wasClean && reconnectAttempts.current < maxReconnectAttempts) {
          reconnectAttempts.current++;
          console.log(`WebSocket disconnected. Attempting to reconnect (${reconnectAttempts.current}/${maxReconnectAttempts})`);
          
          reconnectTimeout.current = setTimeout(() => {
            connect();
          }, Math.pow(2, reconnectAttempts.current) * 1000); // Exponential backoff
        }
      };

      ws.current.onerror = (event) => {
        setError('WebSocket error occurred');
        console.error('WebSocket error:', event);
      };
    } catch (err) {
      setError('Failed to create WebSocket connection');
      console.error('WebSocket connection error:', err);
    }
  }, [url]);

  useEffect(() => {
    connect();

    return () => {
      if (reconnectTimeout.current) {
        clearTimeout(reconnectTimeout.current);
      }
      if (ws.current) {
        ws.current.close();
      }
    };
  }, [connect]);

  const sendMessage = useCallback((message) => {
    if (ws.current && readyState === WebSocket.OPEN) {
      try {
        const messageString = typeof message === 'string' ? message : JSON.stringify(message);
        ws.current.send(messageString);
        return true;
      } catch (err) {
        setError('Failed to send message');
        console.error('Send message error:', err);
        return false;
      }
    }
    return false;
  }, [readyState]);

  const close = useCallback(() => {
    if (ws.current) {
      ws.current.close();
    }
  }, []);

  return {
    lastMessage,
    readyState,
    error,
    sendMessage,
    close,
    reconnect: connect
  };
};

export default useWebSocket;
