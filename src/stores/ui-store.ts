import { create } from 'zustand';
import type { FlowFilter } from '@/types';

export type PageId =
  | 'landing'
  | 'dashboard'
  | 'capture'
  | 'flows'
  | 'inspector'
  | 'intelligence'
  | 'sessions'
  | 'settings';

interface UIState {
  currentPage: PageId;
  selectedPacketId: string | null;
  inspectorOpen: boolean;
  authorizationAccepted: boolean;
  showAuthorizationDialog: boolean;
  sidebarCollapsed: boolean;
  searchQuery: string;
  /** When set, the packet table shows only this conversation's packets. */
  flowFilter: FlowFilter | null;
  setCurrentPage: (page: PageId) => void;
  setSelectedPacket: (packetId: string | null) => void;
  setInspectorOpen: (open: boolean) => void;
  acceptAuthorization: () => void;
  setShowAuthorizationDialog: (show: boolean) => void;
  toggleSidebar: () => void;
  setSearchQuery: (query: string) => void;
  setFlowFilter: (filter: FlowFilter | null) => void;
}

export const useUIStore = create<UIState>((set) => ({
  currentPage: 'landing',
  selectedPacketId: null,
  inspectorOpen: false,
  authorizationAccepted: false,
  showAuthorizationDialog: false,
  sidebarCollapsed: false,
  searchQuery: '',
  flowFilter: null,

  setCurrentPage: (page) => set({ currentPage: page }),
  setSelectedPacket: (packetId) =>
    set({ selectedPacketId: packetId, inspectorOpen: packetId !== null }),
  setInspectorOpen: (open) => set({ inspectorOpen: open }),
  acceptAuthorization: () =>
    set({ authorizationAccepted: true, showAuthorizationDialog: false }),
  setShowAuthorizationDialog: (show) =>
    set({ showAuthorizationDialog: show }),
  toggleSidebar: () =>
    set((state) => ({ sidebarCollapsed: !state.sidebarCollapsed })),
  setSearchQuery: (query) => set({ searchQuery: query }),
  setFlowFilter: (filter) => set({ flowFilter: filter }),
}));