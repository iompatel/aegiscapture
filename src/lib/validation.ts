import { z } from 'zod';

export const filterSchema = z
  .string()
  .max(500, 'Filter must be less than 500 characters')
  .refine(
    (val) => !/\b(inject|spoof|attack|exploit)\b/i.test(val),
    'Filter contains unsafe patterns'
  )
  .optional()
  .default('');

export const noteSchema = z.object({
  content: z
    .string()
    .min(1, 'Note cannot be empty')
    .max(5000, 'Note must be less than 5000 characters'),
  tags: z.array(z.string().max(50)).max(10, 'Maximum 10 tags allowed').default([]),
});

export const bookmarkSchema = z.object({
  packetId: z.string().min(1),
  title: z.string().min(1, 'Title is required').max(200, 'Title too long'),
  description: z.string().max(1000, 'Description too long').optional().default(''),
  color: z.string().regex(/^#[0-9a-fA-F]{6}$/).default('#0A84FF'),
});

export const exportOptionsSchema = z.object({
  format: z.enum(['csv', 'json', 'pcap']),
  includeRawData: z.boolean().default(false),
  redactSensitive: z.boolean().default(true),
  packetIds: z.array(z.string()).optional(),
  sessionId: z.string().optional(),
  dateRange: z
    .object({
      start: z.number(),
      end: z.number(),
    })
    .optional(),
});

export const settingsSchema = z.object({
  theme: z.enum(['dark', 'light', 'system']),
  reducedMotion: z.boolean(),
  dataRetentionDays: z.number().int().min(1).max(365),
  alertThresholds: z.object({
    dnsQueriesPerSecond: z.number().int().min(1).max(10000),
    failedConnectionsPerMinute: z.number().int().min(1).max(10000),
    outboundDataMBPerMinute: z.number().min(1).max(10000),
    connectionsToSameDestination: z.number().int().min(1).max(100000),
    unusualPortThreshold: z.number().int().min(1024).max(65535),
  }),
  exportDirectory: z.string().min(1, 'Export directory is required'),
  redactByDefault: z.boolean(),
  autoStartCapture: z.boolean(),
  showPacketNumbers: z.boolean(),
  showTimestampFormat: z.enum(['absolute', 'relative', 'epoch']),
  maxPacketsInMemory: z.number().int().min(1000).max(1000000),
  captureBufferSize: z.number().int().min(65535).max(8388608),
});

export const interfaceSchema = z.object({
  name: z.string(),
  displayName: z.string(),
  description: z.string(),
  isUp: z.boolean(),
  isLoopback: z.boolean(),
  addresses: z.array(
    z.object({
      ip: z.string(),
      netmask: z.string(),
      family: z.enum(['IPv4', 'IPv6']),
    })
  ),
});

export type NoteInput = z.infer<typeof noteSchema>;
export type BookmarkInput = z.infer<typeof bookmarkSchema>;
export type ExportOptionsInput = z.infer<typeof exportOptionsSchema>;
export type SettingsInput = z.infer<typeof settingsSchema>;