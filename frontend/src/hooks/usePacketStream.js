import { useEffect, useRef, useState, useCallback } from "react";

const MAX_PACKETS = 500;

export function usePacketStream() {
  const [packets, setPackets] = useState([]);
  const [stats, setStats] = useState({
    total: 0, tcp: 0, udp: 0, icmp: 0, arp: 0, other: 0,
    bytes: 0, rate_history: [], top_talkers: [],
    dns_log: [], connections: [], alerts: [],
  });
  const [alerts, setAlerts] = useState([]);
  const [connected, setConnected] = useState(false);
  const [paused, setPaused] = useState(false);

  const wsRef = useRef(null);
  const pausedRef = useRef(false);
  const bufferRef = useRef([]);

  pausedRef.current = paused;

  const connect = useCallback(() => {
    const ws = new WebSocket("ws://localhost:8765");
    wsRef.current = ws;

    ws.onopen = () => setConnected(true);
    ws.onclose = () => {
      setConnected(false);
      setTimeout(connect, 2000);
    };

    ws.onmessage = (e) => {
      const msg = JSON.parse(e.data);

      if (msg.type === "replay" || msg.type === "batch") {
        const incoming = msg.type === "replay" ? msg.data : msg.packets;

        if (msg.stats) {
          setStats(msg.stats);
        }

        if (msg.alerts?.length) {
          setAlerts(prev => [...msg.alerts, ...prev].slice(0, 50));
        }

        if (pausedRef.current) {
          bufferRef.current = [...bufferRef.current, ...incoming].slice(-200);
          return;
        }

        setPackets(prev => {
          const next = [...incoming, ...prev].slice(0, MAX_PACKETS);
          return next;
        });
      }

      if (msg.type === "stats_snapshot") {
        setStats(msg.data);
      }
    };
  }, []);

  useEffect(() => {
    connect();
    return () => wsRef.current?.close();
  }, [connect]);

  const togglePause = useCallback(() => {
    setPaused(p => {
      if (p) {
        // resuming — flush buffer
        const buf = bufferRef.current;
        bufferRef.current = [];
        setPackets(prev => [...buf, ...prev].slice(0, MAX_PACKETS));
      }
      return !p;
    });
  }, []);

  const clearPackets = useCallback(() => {
    setPackets([]);
    bufferRef.current = [];
  }, []);

  return { packets, stats, alerts, connected, paused, togglePause, clearPackets };
}
