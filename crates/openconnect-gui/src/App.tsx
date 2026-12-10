import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useCallback, useEffect, useState } from "react";
import { atom, useAtom } from "jotai";
import { ToastContainer } from "react-toastify";
import Lottie from "lottie-react";
import { useKey } from "react-use";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardFooter } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { TauriTitleBar } from "./Titlebar";
import { ServerSelector } from "./ServerSelector";
import bg from "./assets/bg.jpeg";
import { useStoredConfigs } from "./state";
import { toastError, toastSuccess } from "./lib/toast";
import connected from "./assets/connected-animate.json";
import { AboutModal } from "./About";
import { CertPromptModal } from "./CertPromptModal";
import { FormPromptModal } from "./FormPromptModal";

enum EStatus {
  Initialized = "INITIALIZED",
  Disconnecting = "DISCONNECTING",
  Disconnected = "DISCONNECTED",
  Connecting = "CONNECTING",
  Connected = "CONNECTED",
  Error = "ERROR",
}
interface VpnStatus {
  status: EStatus;
  message?: string;
}

/** Route frontend state transitions into the backend tracing log (`/Library/Logs/openconnect-rs…`)
 *  so connect-UI phases can be correlated with backend events in one place. */
const logUi = (message: string) => {
  invoke("ui_log", { message }).catch(() => {});
};

/** Shared flag between the prompt listeners and the status listener below:
 *  true from the moment an auth/cert prompt arrives until the next real
 *  status transition. Never reset the UI to INITIALIZED in that window. */
const promptTracker = { pending: false };

const vpnStatusAtom = atom<VpnStatus>({ status: EStatus.Initialized });
vpnStatusAtom.onMount = (set) => {
  const unlistenPromise = listen<VpnStatus>("vpnStatus", (event) => {
    logUi(`vpnStatus EVENT -> ${JSON.stringify(event.payload)}`);
    if (
      event.payload.status === EStatus.Initialized &&
      promptTracker.pending
    ) {
      logUi("ignored mid-connect INITIALIZED (auth/cert prompt pending)");
      return;
    }
    promptTracker.pending = false;
    set(event.payload);
  });
  return () => {
    unlistenPromise.then((unlisten) => unlisten());
  };
};

function App() {
  const [vpnStatus, setVpnStatus] = useAtom(vpnStatusAtom);

  const resetToDetails = () =>
    setVpnStatus({ status: EStatus.Disconnected });
  const { selectedServer } = useStoredConfigs();
  const [isAboutOpened, setIsAboutOpened] = useState(false);
  const [mounted, setMounted] = useState(false);

  const handleConnect = useCallback(async () => {
    if (selectedServer) {
      logUi(
        `connect clicked: server=${selectedServer.name} authType=${selectedServer.authType} prevStatus=${vpnStatus.status}`
      );
      // Optimistic UI: show Connecting immediately, before the backend emits its own
      // status events (password auth can resolve faster than the event round-trip).
      // The message mirrors the first phase of the auth flow so the user sees what
      // is happening right away.
      setVpnStatus({
        status: EStatus.Connecting,
        message:
          selectedServer.authType === "oidc"
            ? "Retrieving cookies via browser"
            : "Contacting VPN gateway",
      });
      logUi("optimistic Connecting set");
      try {
        switch (selectedServer.authType) {
          case "oidc":
            await invoke("connect_with_oidc", {
              serverName: selectedServer.name,
            });
            break;
          case "password":
            await invoke("connect_with_password", {
              serverName: selectedServer.name,
            });
            break;
        }
      } catch (e) {
        logUi(`connect invoke REJECTED: ${JSON.stringify(e)}`);
        toastError(e);
        // Return to the details view when a connect attempt fails so a retry
        // is possible without restarting the app.
        resetToDetails();
      }
    }
  }, [selectedServer]);

  const handleDisconnect = useCallback(async () => {
    try {
      await invoke("disconnect");
    } catch (e) {
      toastError(e);
    }
  }, []);

  useKey(
    "Enter",
    (evt) => {
      if (
        isAboutOpened ||
        document.querySelector("[role='dialog']") ||
        (evt.target instanceof HTMLElement &&
          evt.target.closest("input, textarea, select, button, [role='listbox']"))
      ) {
        return;
      }
      if (vpnStatus.status === EStatus.Connected) {
        handleDisconnect();
      } else if (selectedServer) {
        handleConnect();
      }
    },
    undefined,
    [isAboutOpened, vpnStatus, selectedServer, handleConnect, handleDisconnect]
  );

  useEffect(() => {
    if (vpnStatus.status === EStatus.Error) {
      toastError({ code: "VPN_ERROR", message: vpnStatus.message ?? "" });
    }
  }, [vpnStatus.status, vpnStatus.message]);

  // Track pending auth/cert prompts so the status listener above can ignore
  // any spurious mid-connect INITIALIZED (e.g. a late-arriving constructor
  // event) instead of hiding an OTP prompt behind the idle screen.
  useEffect(() => {
    const unlistenForm = listen("vpnFormPrompt", () => {
      promptTracker.pending = true;
    });
    const unlistenCert = listen("vpnCertPrompt", () => {
      promptTracker.pending = true;
    });
    return () => {
      unlistenForm.then((fn) => fn());
      unlistenCert.then((fn) => fn());
    };
  }, []);

  useEffect(() => {
    invoke("trigger_state_retrieve");
    setMounted(true);

    const unlistenUri = listen<string>("oidcvpn-uri", (event) => {
      toastSuccess(`Received callback URI: ${event.payload}`);
    });
    return () => {
      unlistenUri.then((unlisten) => unlisten());
    };
  }, []);

  return (
    <>
      <ToastContainer
        className="min-w-[600px]"
        theme="dark"
        hideProgressBar={false}
        autoClose={5000}
      />
      <main className="dark relative flex h-screen flex-col items-center justify-center overflow-hidden rounded-lg border-none text-foreground select-none">
        <div className="fixed inset-0 z-[-5] overflow-hidden rounded-lg">
          <img
            src={bg}
            alt="bg"
            style={{ objectFit: "cover" }}
            className={`h-full w-full scale-[120%] brightness-60 contrast-75 transition-all duration-[2000ms] ${
              mounted ? "blur-md" : "blur-xs"
            }`}
          />
        </div>
        <TauriTitleBar />
        <h1 className="cursor-default pb-8 text-3xl font-light tracking-tight select-none [text-shadow:_0px_0px_10px_rgb(0_0_0_/_90%)]">
          Openconnect RS
        </h1>
        <Card className="min-h-[400px] w-[620px] max-w-[800px] justify-between bg-card/75 shadow-2xl ring-white/10 backdrop-blur-xl">
          <CardContent className="flex flex-1 flex-col pt-1">
            {(() => {
              switch (vpnStatus.status) {
                case EStatus.Initialized:
                case EStatus.Disconnected:
                case EStatus.Error:
                  return <ServerSelector />;
                case EStatus.Connecting:
                  return (
                    <div className="flex h-full w-full flex-1 flex-col items-center justify-center gap-4">
                      <div className="flex items-center gap-3">
                        <Spinner className="size-6 text-emerald-400" />
                        <span className="text-base">Connecting...</span>
                      </div>
                      {vpnStatus.message && (
                        <p className="text-sm text-muted-foreground">
                          {vpnStatus.message}
                        </p>
                      )}
                    </div>
                  );

                case EStatus.Disconnecting:
                  return (
                    <div className="flex h-full w-full flex-1 items-center justify-center">
                      <div className="flex items-center gap-3">
                        <Spinner className="size-6 text-emerald-400" />
                        <span className="text-base">Disconnecting...</span>
                      </div>
                    </div>
                  );

                case EStatus.Connected:
                  return (
                    <div className="flex h-full w-full flex-1 flex-col items-center justify-center gap-4">
                      {/* thanks https://lottiefiles.com/animations/trusted-sites-animation-dkgE4eMn7w */}
                      <Lottie
                        animationData={connected}
                        style={{ width: "100px", height: "100px" }}
                      />
                      <div className="text-base font-medium">Connected</div>
                    </div>
                  );
              }
            })()}
          </CardContent>
          <CardFooter className="justify-center border-white/10 bg-black/15 py-4">
            {vpnStatus.status === EStatus.Connected && (
              <Button
                type="button"
                size="lg"
                className="w-1/2"
                onClick={handleDisconnect}
              >
                Disconnect [Enter]
              </Button>
            )}
            {vpnStatus.status === EStatus.Disconnected ||
            vpnStatus.status === EStatus.Initialized ||
            vpnStatus.status === EStatus.Error ? (
              <Button
                type="button"
                size="lg"
                className="w-full bg-emerald-600 text-white hover:bg-emerald-500"
                onClick={handleConnect}
              >
                Connect [Enter]
              </Button>
            ) : null}
          </CardFooter>
        </Card>
        <div className="mt-10 cursor-default text-xs font-light text-white/80 select-none">
          Source codes license - LGPL
        </div>
        <div className="mt-1 cursor-default text-xs font-light text-white/80 select-none">
          Copyright @2024 hlhr202{" "}
        </div>
        <div className="mt-1 text-xs font-light select-none">
          <button
            type="button"
            className="cursor-pointer rounded-xs text-xs text-white underline underline-offset-4 outline-none hover:text-white/80 focus-visible:ring-2 focus-visible:ring-ring/50"
            onClick={() => setIsAboutOpened(true)}
          >
            About this App
          </button>
        </div>
        <CertPromptModal />
        <FormPromptModal />
        <AboutModal
          isOpen={isAboutOpened}
          onOpen={() => setIsAboutOpened(true)}
          onOpenChange={setIsAboutOpened}
        />
      </main>
    </>
  );
}

export default App;
