import React, { createContext, useContext, useReducer, useEffect } from 'react';
import { apiCall, API_ENDPOINTS } from '../utils/api';

// Auth context for managing authentication state
const AuthContext = createContext();

// Auth action types
const AUTH_ACTIONS = {
  LOGIN_START: 'LOGIN_START',
  LOGIN_SUCCESS: 'LOGIN_SUCCESS',
  LOGIN_FAILURE: 'LOGIN_FAILURE',
  LOGOUT: 'LOGOUT',
  TOKEN_REFRESH: 'TOKEN_REFRESH'
};

// Auth reducer
const authReducer = (state, action) => {
  switch (action.type) {
    case AUTH_ACTIONS.LOGIN_START:
      return { ...state, loading: true, error: null };
    case AUTH_ACTIONS.LOGIN_SUCCESS:
      return {
        ...state,
        loading: false,
        isAuthenticated: true,
        user: action.payload.user,
        token: action.payload.token,
        expiresAt: action.payload.expiresAt,
        error: null
      };
    case AUTH_ACTIONS.LOGIN_FAILURE:
      return {
        ...state,
        loading: false,
        isAuthenticated: false,
        user: null,
        token: null,
        expiresAt: null,
        error: action.payload
      };
    case AUTH_ACTIONS.LOGOUT:
      return {
        ...state,
        isAuthenticated: false,
        user: null,
        token: null,
        expiresAt: null,
        loading: false,
        error: null
      };
    case AUTH_ACTIONS.TOKEN_REFRESH:
      return {
        ...state,
        token: action.payload.token,
        expiresAt: action.payload.expiresAt
      };
    default:
      return state;
  }
};

// Initial state
const initialState = {
  isAuthenticated: false,
  user: null,
  token: localStorage.getItem('token'),
  expiresAt: localStorage.getItem('tokenExpiresAt'),
  loading: false,
  error: null
};

// Auth provider component
export const AuthProvider = ({ children }) => {
  const [state, dispatch] = useReducer(authReducer, initialState);

  // Check token validity on mount
  useEffect(() => {
    // For development, bypass authentication and set user as authenticated
    const devMode = true; // Set to false for production
    
    if (devMode) {
      dispatch({
        type: AUTH_ACTIONS.LOGIN_SUCCESS,
        payload: {
          user: {
            id: 'dev-user',
            username: 'admin',
            email: 'admin@cyberhandsome.local',
            roles: ['admin'],
            is_active: true
          },
          token: 'dev-token',
          expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000)
        }
      });
      return;
    }
    
    const token = localStorage.getItem('token');
    const expiresAt = localStorage.getItem('tokenExpiresAt');
    
    if (token && expiresAt) {
      const expirationTime = new Date(expiresAt);
      if (expirationTime > new Date()) {
        // Token is valid, fetch user profile
        fetchUserProfile();
      } else {
        // Token expired, clear it
        logout();
      }
    }
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const fetchUserProfile = async () => {
    try {
      // For development, use mock user profile
      const devMode = true; // Set to false for production
      if (devMode) {
        const userData = {
          id: 'dev-user',
          username: 'admin',
          email: 'admin@cyberhandsome.local',
          roles: ['admin'],
          is_active: true
        };
        
        dispatch({
          type: AUTH_ACTIONS.LOGIN_SUCCESS,
          payload: {
            user: userData,
            token: 'dev-token',
            expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000)
          }
        });
        return;
      }
      
      const userData = await apiCall(API_ENDPOINTS.AUTH_PROFILE);
      dispatch({
        type: AUTH_ACTIONS.LOGIN_SUCCESS,
        payload: {
          user: userData,
          token: localStorage.getItem('token'),
          expiresAt: new Date(localStorage.getItem('tokenExpiresAt'))
        }
      });
    } catch (error) {
      console.error('Failed to fetch user profile:', error);
      logout();
    }
  };

  const login = async (username, password) => {
    dispatch({ type: AUTH_ACTIONS.LOGIN_START });
    
    // For development, use mock authentication
    const devMode = true; // Set to false for production
    if (devMode) {
      // Simulate successful login
      setTimeout(() => {
        dispatch({
          type: AUTH_ACTIONS.LOGIN_SUCCESS,
          payload: {
            user: {
              id: 'dev-user',
              username: username,
              email: 'admin@cyberhandsome.local',
              roles: ['admin'],
              is_active: true
            },
            token: 'dev-token',
            expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000)
          }
        });
      }, 500); // Simulate network delay
      
      return { success: true };
    }
    
    try {
      const response = await fetch(`http://localhost:8081${API_ENDPOINTS.LOGIN}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ username, password })
      });
      
      const data = await response.json();
      
      if (!response.ok) {
        throw new Error(data.error || 'Login failed');
      }
      
      // Store token and expiry
      localStorage.setItem('token', data.token);
      localStorage.setItem('tokenExpiresAt', data.expires_at);
      
      dispatch({
        type: AUTH_ACTIONS.LOGIN_SUCCESS,
        payload: {
          user: data.user,
          token: data.token,
          expiresAt: new Date(data.expires_at)
        }
      });
      
      return { success: true };
    } catch (error) {
      dispatch({
        type: AUTH_ACTIONS.LOGIN_FAILURE,
        payload: error.message
      });
      return { success: false, error: error.message };
    }
  };

  const logout = () => {
    localStorage.removeItem('token');
    localStorage.removeItem('tokenExpiresAt');
    dispatch({ type: AUTH_ACTIONS.LOGOUT });
  };

  const refreshToken = async () => {
    try {
      const response = await apiCall(API_ENDPOINTS.AUTH_REFRESH);
      localStorage.setItem('token', response.token);
      localStorage.setItem('tokenExpiresAt', response.expires_at);
      
      dispatch({
        type: AUTH_ACTIONS.TOKEN_REFRESH,
        payload: {
          token: response.token,
          expiresAt: new Date(response.expires_at)
        }
      });
    } catch (error) {
      console.error('Failed to refresh token:', error);
      logout();
    }
  };

  const value = {
    ...state,
    login,
    logout,
    refreshToken
  };

  return (
    <AuthContext.Provider value={value}>
      {children}
    </AuthContext.Provider>
  );
};

// Hook to use auth context
export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};

export default AuthContext;
