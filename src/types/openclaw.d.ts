declare module "openclaw/plugin-sdk/plugin-entry" {
  export interface ToolContentText {
    type: "text";
    text: string;
  }

  export interface ToolResult<TDetails = Record<string, unknown>> {
    content: ToolContentText[];
    details?: TDetails;
  }

  export interface RegisteredTool<TParams = Record<string, unknown>, TDetails = Record<string, unknown>> {
    name: string;
    description: string;
    parameters: unknown;
    outputSchema?: unknown;
    catalogMode?: "direct-only" | "code-mode" | "both";
    execute: (toolCallId: string, params: TParams) => Promise<ToolResult<TDetails>>;
  }

  export interface RegisterToolOptions {
    optional?: boolean;
    name?: string;
    promptGuidance?: string;
  }

  export interface BeforeToolCallEvent {
    toolName: string;
    params: Record<string, unknown>;
    toolCallId?: string;
  }

  export interface ToolHookContext {
    sessionId?: string;
    agentId?: string;
    workspaceDir?: string;
  }

  export type BeforeToolCallResult =
    | void
    | undefined
    | {
        block: true;
        blockReason: string;
      }
    | {
        params: Record<string, unknown>;
      }
    | {
        requireApproval: {
          title: string;
          description: string;
          severity?: "info" | "warning" | "critical";
          timeoutMs?: number;
          timeoutBehavior?: "deny" | "allow";
        };
      };

  export interface PluginLogger {
    info?: (message: string, ...args: unknown[]) => void;
    warn?: (message: string, ...args: unknown[]) => void;
    error?: (message: string, ...args: unknown[]) => void;
    debug?: (message: string, ...args: unknown[]) => void;
  }

  export interface OpenClawPluginApi {
    id: string;
    pluginConfig?: Record<string, unknown>;
    workspaceDir?: string;
    logger?: PluginLogger;
    registerTool: <TParams = Record<string, unknown>, TDetails = Record<string, unknown>>(
      tool: RegisteredTool<TParams, TDetails>,
      options?: RegisterToolOptions
    ) => void;
    on: (
      eventName: "before_tool_call",
      handler: (
        event: BeforeToolCallEvent,
        ctx: ToolHookContext
      ) => Promise<BeforeToolCallResult> | BeforeToolCallResult,
      options?: {
        matcher?: string[];
        priority?: number;
      }
    ) => void;
  }

  export interface OpenClawPluginDefinition {
    id: string;
    name: string;
    description: string;
    version?: string;
    register: (api: OpenClawPluginApi) => void;
  }

  export function definePluginEntry(definition: OpenClawPluginDefinition): OpenClawPluginDefinition;
}
