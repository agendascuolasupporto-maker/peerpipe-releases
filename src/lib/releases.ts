import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';

const PlatformReleaseSchema = z.object({
  label: z.string().min(1),
  fileName: z.string().min(1),
  url: z.string().min(1),
  size: z.string().min(1),
  requirements: z.string().min(1),
  sha256: z.string().regex(/^[a-fA-F0-9]{64}$/, 'SHA-256 non valido (attesi 64 caratteri esadecimali)'),
});

export const ReleasesSchema = z.object({
  version: z.string().min(1),
  releasedAt: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'Data attesa in formato YYYY-MM-DD'),
  platforms: z.object({
    windows: PlatformReleaseSchema,
    android: PlatformReleaseSchema,
  }),
});

export type PlatformRelease = z.infer<typeof PlatformReleaseSchema>;
export type ReleasesManifest = z.infer<typeof ReleasesSchema>;

export function loadReleasesManifest(): ReleasesManifest {
  const filePath = path.join(process.cwd(), 'public', 'releases.json');
  const raw = fs.readFileSync(filePath, 'utf-8');
  const parsed: unknown = JSON.parse(raw);
  return ReleasesSchema.parse(parsed);
}
