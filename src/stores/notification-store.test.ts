import { describe, it, expect, beforeEach } from 'vitest';
import { useNotificationStore } from './notification-store';

beforeEach(() => {
  useNotificationStore.getState().clear();
});

describe('notification store', () => {
  it('adds a notification with defaults', () => {
    useNotificationStore.getState().success('Saved', 'Everything is fine.');
    const all = useNotificationStore.getState().notifications;
    expect(all).toHaveLength(1);
    expect(all[0].type).toBe('success');
    expect(all[0].title).toBe('Saved');
    expect(all[0].message).toBe('Everything is fine.');
  });

  it('caps the visible stack and evicts the oldest', () => {
    const { info } = useNotificationStore.getState();
    for (let i = 0; i < 6; i++) info(`Message ${i}`);
    const all = useNotificationStore.getState().notifications;
    expect(all).toHaveLength(4);
    // Newest first.
    expect(all[0].title).toBe('Message 5');
  });

  it('dismisses by id', () => {
    useNotificationStore.getState().error('Oops');
    const id = useNotificationStore.getState().notifications[0].id;
    useNotificationStore.getState().dismiss(id);
    expect(useNotificationStore.getState().notifications).toHaveLength(0);
  });

  it('clear empties the stack', () => {
    useNotificationStore.getState().warning('Careful');
    useNotificationStore.getState().clear();
    expect(useNotificationStore.getState().notifications).toHaveLength(0);
  });
});
