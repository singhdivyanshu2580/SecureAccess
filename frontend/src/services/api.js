import axios from 'axios';

const baseURL = import.meta.env.VITE_API_BASE_URL || '/api';

const api = axios.create({
  baseURL,
  withCredentials: true,
  headers: {
    'Content-Type': 'application/json',
  },
});

let csrfToken = null;
let csrfPromise = null;

export function setCsrfToken(token) {
  csrfToken = token || null;
}

export async function ensureCsrfToken() {
  if (csrfToken) return csrfToken;
  if (!csrfPromise) {
    csrfPromise = api
      .get('/auth/csrf-token')
      .then((response) => {
        csrfToken = response.data?.csrf_token || null;
        return csrfToken;
      })
      .finally(() => {
        csrfPromise = null;
      });
  }
  return csrfPromise;
}

// Attach X-CSRF-Token automatically on all state-changing HTTP requests
api.interceptors.request.use(async (config) => {
  const method = (config.method || 'get').toUpperCase();
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    const token = csrfToken || (await ensureCsrfToken());
    if (token) {
      config.headers['X-CSRF-Token'] = token;
    }
  }
  return config;
});

// Keep CSRF token synchronized and clear stale CSRF token on 403 CSRF rejections
api.interceptors.response.use(
  (response) => {
    if (response.data && response.data.csrf_token) {
      csrfToken = response.data.csrf_token;
    }
    return response;
  },
  (error) => {
    const status = error?.response?.status;
    const msg = error?.response?.data?.error || '';
    if (status === 403 && msg.toLowerCase().includes('csrf')) {
      csrfToken = null;
    }
    return Promise.reject(error);
  }
);

export function extractErrorMessage(err, fallback = 'An unexpected error occurred.') {
  const serverError = err?.response?.data?.error || err?.response?.data?.message;
  if (serverError) return serverError;

  if (!err?.response) {
    return 'Cannot reach the SecureAccess backend server. Verify the Flask server is running on port 5000.';
  }

  const status = err.response.status;
  if (status === 404) {
    return 'API endpoint not found (404). Verify the SecureAccess Flask backend is running on port 5000 without port conflicts.';
  }
  if (status === 403) {
    return 'Access denied or expired security token (403). Please refresh the page and try again.';
  }
  if (status >= 500) {
    return `Backend server error (${status}). Verify Flask and MySQL are running properly.`;
  }

  return err?.message || fallback;
}

export default api;
