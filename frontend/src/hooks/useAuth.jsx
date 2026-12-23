import { createContext, useContext, useState, useCallback } from "react";
import { login as loginRequest } from "../services/api";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => localStorage.getItem("wvs_user"));

  const login = useCallback(async (username, password, remember) => {
    const res = await loginRequest(username, password, remember);
    localStorage.setItem("wvs_token", res.data.token);
    localStorage.setItem("wvs_user", res.data.username);
    setUser(res.data.username);
    return res.data;
  }, []);

  const logout = useCallback(() => {
    localStorage.removeItem("wvs_token");
    localStorage.removeItem("wvs_user");
    setUser(null);
  }, []);

  return (
    <AuthContext.Provider value={{ user, login, logout, isAuthenticated: !!user }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
