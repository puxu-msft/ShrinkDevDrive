import type {
  BridgeError,
  InvokeCallbacks,
  LogEventPayload,
  OccupyingProcessInfo,
  ProgressEventPayload,
} from './types';

export interface HostEvent {
  eventName: string;
  data: Record<string, unknown> | null;
}

export interface IHostBridge {
  readonly isWebViewHost: boolean;
  invoke<TResult>(action: string, payload?: unknown, callbacks?: InvokeCallbacks): Promise<TResult>;
  cancel(targetRequestId: string): Promise<void>;
  pause(targetRequestId: string): Promise<void>;
  onHostEvent(listener: (event: HostEvent) => void): () => void;
}

interface RawInboundMessage {
  type: 'response' | 'progress' | 'log' | 'hostEvent';
  requestId?: string;
  ok?: boolean;
  data?: unknown;
  exitCode?: number;
  errorCode?: string;
  errorMessage?: string;
  occupyingProcesses?: OccupyingProcessInfo[];
  progress?: ProgressEventPayload;
  log?: LogEventPayload;
  eventName?: string;
}

interface ChromeWebView {
  postMessage(message: unknown): void;
  addEventListener(type: 'message', listener: (ev: { data: unknown }) => void): void;
  removeEventListener(type: 'message', listener: (ev: { data: unknown }) => void): void;
}

declare global {
  interface Window {
    chrome?: {
      webview?: ChromeWebView;
    };
  }
}

export function createBridgeError(
  message: string,
  exitCode: number,
  errorCode: string,
  occupyingProcesses?: OccupyingProcessInfo[],
  data?: unknown,
): BridgeError {
  const err = new Error(message) as BridgeError;
  err.exitCode = exitCode;
  err.errorCode = errorCode;
  err.occupyingProcesses = occupyingProcesses;
  err.data = data;
  return err;
}

function generateRequestId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `req-${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

export class WebView2HostBridge implements IHostBridge {
  public readonly isWebViewHost = true;

  private readonly webview: ChromeWebView;
  private readonly pending = new Map<
    string,
    {
      resolve: (value: unknown) => void;
      reject: (reason: unknown) => void;
      onProgress?: (p: ProgressEventPayload) => void;
      onLog?: (l: LogEventPayload) => void;
    }
  >();
  private readonly hostListeners = new Set<(event: HostEvent) => void>();

  constructor(webview: ChromeWebView) {
    this.webview = webview;
    this.webview.addEventListener('message', this.handleMessage);
  }

  private readonly handleMessage = (ev: { data: unknown }): void => {
    const msg: RawInboundMessage | null =
      typeof ev.data === 'string'
        ? (JSON.parse(ev.data) as RawInboundMessage)
        : (ev.data as RawInboundMessage);

    if (!msg || !msg.type) return;

    if (msg.type === 'hostEvent' && msg.eventName) {
      const hostEvent: HostEvent = {
        eventName: msg.eventName,
        data: (msg.data as Record<string, unknown> | null) ?? null,
      };
      for (const listener of this.hostListeners) {
        listener(hostEvent);
      }
      return;
    }

    if (!msg.requestId) return;
    const entry = this.pending.get(msg.requestId);
    if (!entry) return;

    if (msg.type === 'progress' && msg.progress) {
      entry.onProgress?.(msg.progress);
      return;
    }

    if (msg.type === 'log' && msg.log) {
      entry.onLog?.(msg.log);
      return;
    }

    if (msg.type === 'response') {
      this.pending.delete(msg.requestId);
      if (msg.ok) {
        entry.resolve(msg.data);
      } else {
        entry.reject(
          createBridgeError(
            msg.errorMessage ?? '操作失败',
            msg.exitCode ?? 1,
            msg.errorCode ?? 'EXECUTION_FAILED',
            msg.occupyingProcesses,
            msg.data,
          ),
        );
      }
    }
  };

  public invoke<TResult>(action: string, payload?: unknown, callbacks?: InvokeCallbacks): Promise<TResult> {
    const requestId = callbacks?.requestId ?? generateRequestId();
    return new Promise<TResult>((resolve, reject) => {
      this.pending.set(requestId, {
        resolve: resolve as (value: unknown) => void,
        reject,
        onProgress: callbacks?.onProgress,
        onLog: callbacks?.onLog,
      });

      this.webview.postMessage({
        requestId,
        action,
        payload: payload ?? null,
      });
    });
  }

  public async cancel(targetRequestId: string): Promise<void> {
    await this.invoke('cancel', { targetRequestId });
  }

  public async pause(targetRequestId: string): Promise<void> {
    await this.invoke('pause', { targetRequestId });
  }

  public onHostEvent(listener: (event: HostEvent) => void): () => void {
    this.hostListeners.add(listener);
    return () => {
      this.hostListeners.delete(listener);
    };
  }
}

class BrowserStandaloneFallbackBridge implements IHostBridge {
  public readonly isWebViewHost = false;

  public invoke<TResult>(action: string): Promise<TResult> {
    return Promise.reject(
      createBridgeError(
        `当前未运行在 ShrinkDevDrive WebView2 宿主中，无法执行 '${action}'。请通过 ShrinkDevDrive.App.exe 启动。`,
        2,
        'NO_HOST_BRIDGE',
      ),
    );
  }

  public async cancel(): Promise<void> {
    return;
  }

  public async pause(): Promise<void> {
    return;
  }

  public onHostEvent(): () => void {
    return () => {};
  }
}

export function createDefaultHostBridge(): IHostBridge {
  if (typeof window !== 'undefined' && window.chrome?.webview) {
    return new WebView2HostBridge(window.chrome.webview);
  }
  return new BrowserStandaloneFallbackBridge();
}
