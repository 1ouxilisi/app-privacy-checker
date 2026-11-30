/**
 * API Context Provider
 */
import React, { createContext, useContext } from 'react';
import { apiService } from './api';

const ApiContext = createContext(null);

export function ApiProvider({ children }) {
  return (
    <ApiContext.Provider value={{ api: apiService }}>
      {children}
    </ApiContext.Provider>
  );
}

export function useApi() {
  const context = useContext(ApiContext);
  if (!context) {
    throw new Error('useApi must be used within ApiProvider');
  }
  return context;
}

export default ApiContext;
