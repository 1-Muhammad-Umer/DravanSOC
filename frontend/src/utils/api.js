import axios from 'axios';

const api = axios.create({
  baseURL: (typeof process !== 'undefined' && process.env?.REACT_APP_API_URL) || '/api',
  timeout: 30000,
  headers: { 'Content-Type': 'application/json' },
});

api.interceptors.request.use((config) => {
  try {
    const stored = JSON.parse(localStorage.getItem('soc-auth') || '{}');
    const token = stored?.state?.accessToken;
    if (token && !config.headers['Authorization']) {
      config.headers['Authorization'] = `Bearer ${token}`;
    }
  } catch (_) {}
  return config;
});

let isRefreshing = false;
let failedQueue = [];

const processQueue = (error, token = null) => {
  failedQueue.forEach((p) => (error ? p.reject(error) : p.resolve(token)));
  failedQueue = [];
};

const forceLogout = () => {
  localStorage.removeItem('soc-auth');
  if (!window.location.pathname.startsWith('/login')) {
    window.location.href = '/login';
  }
};

api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const original = error.config;
    const status = error?.response?.status;
    const code   = error?.response?.data?.code;

    // Skip auth endpoints to avoid redirect loops
    const isAuthRoute = original?.url?.includes('/auth/');

    if (status === 401 && !isAuthRoute) {
      if (!original._retry && code === 'TOKEN_EXPIRED') {
        if (isRefreshing) {
          return new Promise((resolve, reject) => {
            failedQueue.push({ resolve, reject });
          }).then((token) => {
            original.headers['Authorization'] = `Bearer ${token}`;
            return api(original);
          });
        }
        original._retry = true;
        isRefreshing = true;
        try {
          const { useAuthStore } = await import('../store/authStore.js');
          const newToken = await useAuthStore.getState().refreshAccessToken();
          processQueue(null, newToken);
          original.headers['Authorization'] = `Bearer ${newToken}`;
          return api(original);
        } catch (refreshError) {
          processQueue(refreshError, null);
          forceLogout();
          return Promise.reject(refreshError);
        } finally {
          isRefreshing = false;
        }
      }

      // Any other 401 (invalid token, wrong secret, etc.) → clear and redirect
      forceLogout();
    }

    return Promise.reject(error);
  }
);

export default api;
