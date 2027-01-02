import { useRouter } from "next/navigation";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "@/lib/api";
import { forgetRepo } from "@/lib/pendingRepo";
import { toastError } from "@/app/providers";
import type { ScanCreateRequest } from "@/types";

/** Start a scan and open its page. Every "scan" button in the workspace uses this. */
export function useStartScan(onStarted?: () => void) {
  const router = useRouter();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: ScanCreateRequest) => api.createScan(body),
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: ["scans"] });
      forgetRepo();
      onStarted?.();
      router.push("/scan/" + encodeURIComponent(res.scan_id));
    },
    onError: toastError,
  });
}
