"use client";

import { Badge } from "@/components/ui/badge";

export function IntegrityBadge({
  matches,
  exists,
}: {
  matches: boolean | null | undefined;
  exists?: boolean | null;
}) {
  if (exists === false) return <Badge tone="danger">missing artifact</Badge>;
  if (matches === true) return <Badge tone="success">checksum verified</Badge>;
  if (matches === false) return <Badge tone="danger">checksum mismatch</Badge>;
  return <Badge tone="warning">not verifiable</Badge>;
}
