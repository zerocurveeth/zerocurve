import type { WasmProveResult, WasmStatus } from './wasmAdapter';
import type {
  WorkerProvePayload,
  WorkerRequest,
  WorkerResponse,
} from '../workers/prover.worker';

export interface ProveProgressEvent {
  stage: 'merkle' | 'wasm-init' | 'proving' | 'done';
  message: string;
  elapsedMs?: number;
}

class ProverWorkerClient {
  private worker: Worker | null = null;
  private counter = 0;

  private getWorker(): Worker {
    if (!this.worker) {
      this.worker = new Worker(
        new URL('../workers/prover.worker.ts', import.meta.url),
        { type: 'module' },
      );
    }
    return this.worker;
  }

  private nextId(): string {
    this.counter += 1;
    return `zc-prove-${this.counter}-${Date.now()}`;
  }

  async getStatus(): Promise<WasmStatus> {
    const worker = this.getWorker();
    const id = this.nextId();

    return new Promise<WasmStatus>((resolve, reject) => {
      const onMessage = (event: MessageEvent<WorkerResponse>) => {
        const msg = event.data;
        if (msg.id !== id) return;
        if (msg.type === 'STATUS_RESULT') {
          cleanup();
          resolve(msg.status);
        }
      };
      const onError = (err: ErrorEvent) => {
        cleanup();
        reject(new Error(err.message || 'Prover worker failed'));
      };
      const cleanup = () => {
        worker.removeEventListener('message', onMessage);
        worker.removeEventListener('error', onError);
      };

      worker.addEventListener('message', onMessage);
      worker.addEventListener('error', onError);
      worker.postMessage({ type: 'STATUS', id } satisfies WorkerRequest);
    });
  }

  async proveWithdrawal(
    payload: Omit<WorkerProvePayload, 'id'>,
    onProgress?: (event: ProveProgressEvent) => void,
  ): Promise<WasmProveResult> {
    const worker = this.getWorker();
    const id = this.nextId();

    return new Promise<WasmProveResult>((resolve, reject) => {
      const onMessage = (event: MessageEvent<WorkerResponse>) => {
        const msg = event.data;
        if (msg.id !== id) return;

        if (msg.type === 'PROGRESS') {
          onProgress?.({
            stage: msg.stage,
            message: msg.message,
            elapsedMs: msg.elapsedMs,
          });
          return;
        }
        if (msg.type === 'PROVE_SUCCESS') {
          cleanup();
          resolve(msg.result);
          return;
        }
        if (msg.type === 'PROVE_ERROR') {
          cleanup();
          reject(new Error(msg.error));
        }
      };

      const onError = (err: ErrorEvent) => {
        cleanup();
        reject(new Error(err.message || 'Web Worker crashed during STARK proof generation'));
      };

      const cleanup = () => {
        worker.removeEventListener('message', onMessage);
        worker.removeEventListener('error', onError);
      };

      worker.addEventListener('message', onMessage);
      worker.addEventListener('error', onError);
      worker.postMessage({
        type: 'PROVE',
        payload: { ...payload, id },
      } satisfies WorkerRequest);
    });
  }

  terminate(): void {
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
  }
}

export const proverClient = new ProverWorkerClient();
