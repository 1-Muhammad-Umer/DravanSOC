import { create } from 'zustand';

let socket = null;

export const useSocketStore = create((set, get) => ({
  socket: null,
  connected: false,
  alerts: [],

  connect: async (token) => {
    if (get().connected) return;
    const { io } = await import('socket.io-client');
    socket = io(process.env.REACT_APP_WS_URL || '', {
      auth: { token },
      transports: ['websocket', 'polling'],
      reconnectionAttempts: 5,
    });
    socket.on('connect',    () => set({ socket, connected: true }));
    socket.on('disconnect', () => set({ connected: false }));
    socket.on('alert:new',  (a) => set((s) => ({ alerts: [a, ...s.alerts].slice(0, 100) })));
    set({ socket });
  },

  disconnect: () => {
    if (socket) { socket.disconnect(); socket = null; }
    set({ socket: null, connected: false });
  },
}));
