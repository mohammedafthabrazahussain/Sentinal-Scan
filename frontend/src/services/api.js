import axios from "axios";

const api = axios.create({ baseURL: "/api" });

api.interceptors.request.use((config) => {
  const token = localStorage.getItem("wvs_token");
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

api.interceptors.response.use(
  (res) => res,
  (err) => {
    if (err.response?.status === 401) {
      localStorage.removeItem("wvs_token");
      localStorage.removeItem("wvs_user");
      if (window.location.pathname !== "/login") window.location.href = "/login";
    }
    return Promise.reject(err);
  }
);

// --- Auth ---
export const login = (username, password, remember) =>
  api.post("/auth/login", { username, password, remember });

// --- Dashboard ---
export const getDashboardStats = () => api.get("/dashboard/stats");

// --- Scans ---
export const listScans = (q = "") => api.get("/scans", { params: q ? { q } : {} });
export const createScan = (url) => api.post("/scans", { url });
export const getScan = (id) => api.get(`/scans/${id}`);
export const stopScan = (id) => api.post(`/scans/${id}/stop`);
export const deleteScan = (id) => api.delete(`/scans/${id}`);

// --- Reports ---
export const listReports = () => api.get("/reports");
export const generateReport = (scanId) => api.post(`/scans/${scanId}/report`);
export const deleteReport = (id) => api.delete(`/reports/${id}`);
export const reportDownloadUrl = (reportId) => `/api/reports/${reportId}/download`;

export default api;
