'use strict';
const jwt = require('jsonwebtoken');
const logger = require('../utils/logger');

const initSocketHandlers = (io) => {
  // Auth middleware for sockets
  io.use((socket, next) => {
    const token = socket.handshake.auth?.token || socket.handshake.headers?.authorization?.split(' ')[1];
    if (!token) return next(new Error('Authentication required'));
    try {
      const decoded = jwt.verify(token, process.env.JWT_SECRET);
      socket.userId = decoded.sub;
      socket.orgId = decoded.orgId;
      socket.role = decoded.role;
      next();
    } catch {
      next(new Error('Invalid token'));
    }
  });

  io.on('connection', (socket) => {
    const { userId, orgId } = socket;
    logger.info(`Socket connected: user=${userId} org=${orgId}`);

    // Join org room for broadcast events
    socket.join(`org:${orgId}`);

    // Join user-specific room
    socket.join(`user:${userId}`);

    // Allow joining incident room for live updates
    socket.on('join:incident', (incidentId) => {
      socket.join(`incident:${incidentId}`);
    });

    socket.on('leave:incident', (incidentId) => {
      socket.leave(`incident:${incidentId}`);
    });

    // Analyst presence (who's viewing what)
    socket.on('viewing:incident', (incidentId) => {
      socket.to(`incident:${incidentId}`).emit('analyst:viewing', { userId, incidentId });
    });

    socket.on('disconnect', (reason) => {
      logger.info(`Socket disconnected: user=${userId} reason=${reason}`);
    });

    socket.on('error', (err) => {
      logger.error(`Socket error: user=${userId}`, err.message);
    });
  });

  logger.info('Socket.IO handlers initialized');
};

// Helper to emit to specific org
const emitToOrg = (io, orgId, event, data) => {
  io.to(`org:${orgId}`).emit(event, data);
};

// Helper to emit to specific user
const emitToUser = (io, userId, event, data) => {
  io.to(`user:${userId}`).emit(event, data);
};

module.exports = { initSocketHandlers, emitToOrg, emitToUser };
