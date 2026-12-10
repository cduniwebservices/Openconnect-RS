import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useCallback, useEffect, useState } from "react";
import { KeyRound } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Spinner } from "@/components/ui/spinner";
import { toastError } from "./lib/toast";

/** Payload of the `vpnFormPrompt` event (see `form_prompt.rs`). */
interface FormPrompt {
  id: number;
  serverName: string;
  fieldName: string;
  fieldLabel?: string | null;
  masked: boolean;
}

/**
 * Dialog shown when the VPN server asks for an extra credential that is not the stored
 * username/password — typically a second factor such as a Microsoft MFA verification code.
 */
export const FormPromptModal = () => {
  const [queue, setQueue] = useState<FormPrompt[]>([]);
  const [value, setValue] = useState("");
  const [isSubmitting, setIsSubmitting] = useState(false);
  const prompt = queue[0];
  const isMasked = prompt?.masked ?? false;

  useEffect(() => {
    const unlisten = listen<FormPrompt>("vpnFormPrompt", (event) => {
      setQueue((q) => [...q, event.payload]);
      setValue("");
    });
    return () => {
      unlisten.then((fn) => fn());
    };
  }, []);

  const respond = useCallback(
    async (entered: string) => {
      if (!prompt) return;
      setIsSubmitting(true);
      try {
        const trimmed = entered.trim();
        await invoke("respond_form_prompt", {
          id: prompt.id,
          value: trimmed.length > 0 ? trimmed : null,
        });
      } catch (e) {
        toastError(e);
      } finally {
        setIsSubmitting(false);
        setQueue((q) => q.slice(1));
      }
    },
    [prompt]
  );

  const getFieldTitle = (field: FormPrompt | undefined) => {
    if (!field) return "Server verification";
    if (field.fieldLabel) return field.fieldLabel;
    if (field.masked) return "Additional password required";
    return "Additional information required";
  };

  return (
    <Dialog open={!!prompt}>
      <DialogContent
        showCloseButton={false}
        onPointerDownOutside={(e) => e.preventDefault()}
        onEscapeKeyDown={(e) => e.preventDefault()}
        onInteractOutside={(e) => e.preventDefault()}
        className="flex max-h-[85vh] flex-col gap-0 overflow-hidden bg-background/95 p-0 backdrop-blur-xl sm:max-w-md"
      >
        {prompt && (
          <>
            <DialogHeader className="border-b px-6 py-4">
              <DialogTitle className="flex items-center gap-2 text-base">
                <KeyRound className="size-5 shrink-0" />
                <span>{getFieldTitle(prompt)}</span>
              </DialogTitle>
              <DialogDescription className="sr-only">
                Enter the value required by the server, e.g. a second-factor verification code
              </DialogDescription>
            </DialogHeader>
            <form
              className="flex flex-1 flex-col gap-3 px-6 py-4 text-sm leading-relaxed"
              onSubmit={(e) => {
                e.preventDefault();
                respond(value);
              }}
            >
              <p>
                The server <b>{prompt.serverName}</b> is requesting{" "}
                {prompt.fieldLabel ? (
                  <b>&quot;{prompt.fieldLabel}&quot;</b>
                ) : (
                  "additional information"
                )}{" "}
                to complete the authentication
                {isMasked ? "." : " — for example a one-time verification code."}
              </p>
              <Input
                autoFocus
                type={isMasked ? "password" : "text"}
                inputMode={isMasked ? "text" : "numeric"}
                autoComplete="one-time-code"
                placeholder={isMasked ? "" : "123456"}
                value={value}
                onChange={(e) => setValue(e.target.value)}
                disabled={isSubmitting}
              />
            </form>
            <DialogFooter className="mx-0 mb-0 border-t px-6 py-3">
              <Button
                type="button"
                variant="outline"
                disabled={isSubmitting}
                onClick={() => respond("")}
              >
                Skip
              </Button>
              <Button
                type="submit"
                disabled={isSubmitting}
                onClick={() => respond(value)}
              >
                {isSubmitting && <Spinner className="size-3.5" />}
                Submit
              </Button>
            </DialogFooter>
          </>
        )}
      </DialogContent>
    </Dialog>
  );
};
