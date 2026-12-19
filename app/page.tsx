"use client";

import { ChangeEvent, FormEvent, useCallback, useEffect, useRef, useState } from "react";
import jsQR from "jsqr";
import { countVisibleQrCodes } from "./qr-pattern";

const API_URL = process.env.NEXT_PUBLIC_API_URL
  ?? (process.env.NODE_ENV === "development" ? "http://localhost:8000" : "");
type Classification = "Safe" | "Suspicious" | "Malicious";
type AuthMode = "login" | "register" | "forgot" | "reset";
type Indicator = { id: string; category: string; severity: string; score: number; title: string; detail: string; evidence: string };
type Scan = {
  id: string; createdAt: string; payloadPreview: string; payloadType: string;
  userId?: string | null; username?: string | null;
  normalizedUrl?: string | null; domain?: string | null; riskScore: number;
  classification: Classification; recommendation: string; latencyMs: number;
  source: string; expectedLabel?: string | null; indicators: Indicator[];
  observables: { urls: string[]; domains: string[]; ips: string[] };
  redirectChain: { url: string; status: number; domain: string }[];
  threatReport?: { required: boolean; emailSent: boolean; emailStatus?: string; queuedIndicators: string[] };
  paymentContext?: { format: string; validStructure: boolean; validCrc: boolean; missingFields?: string[]; merchantName?: string | null; merchantCity?: string | null; amount?: string | null; currencyCode?: string | null; countryCode?: string | null; pointOfInitiation?: string } | null;
};
type Stats = {
  total: number; safe: number; suspicious: number; malicious: number; meanLatencyMs: number; p95LatencyMs: number;
  admin?: {
    totalUsers: number; pendingUsers: number; activeUsers: number; scansToday: number; scansLast7Days: number; averageScansPerUser: number;
    dailyScans: { day: string; total: number }[];
    topUsers: { id: string; username: string; total: number }[];
  };
};
type Ioc = { id: string; indicator: string; indicator_type: string; severity: string; confidence: number; source: string; active: boolean | number; contributor_username?: string | null };
type User = { id: string; username: string; email?: string | null; role: string; emailVerified?: boolean; createdAt: string };
type UserSummary = User & { accountStatus: "active" | "deactivated" | "archived"; statusUpdatedAt?: string | null; scanCount: number; safeCount: number; riskyCount: number; lastScanAt?: string | null; lastActivityAt?: string | null };
type Activity = { id: string; userId?: string | null; username: string; role: string; action: string; detail: Record<string, string | number>; createdAt: string };

const emptyStats: Stats = {
  total: 0, safe: 0, suspicious: 0, malicious: 0, meanLatencyMs: 0, p95LatencyMs: 0,
};
const navItems = [["dashboard", "Dashboard"], ["scan", "Scanner"], ["history", "Scan history"], ["intel", "Threat intelligence"]] as const;
const shortText = (value: string | null | undefined, length = 48) => {
  if (!value) return "Payload unavailable";
  return value.length > length ? `${value.slice(0, length)}…` : value;
};
const percentage = (value: number, total: number) => total ? `${((value / total) * 100).toFixed(1)}%` : "0.0%";
const apiFetch = (path: string, init: RequestInit = {}) => fetch(`${API_URL}${path}`, { ...init, credentials: "include" });
const MULTIPLE_QR_MESSAGE = "Only one QR code at a time can be scanned.";

export default function Home() {
  const [view, setView] = useState<(typeof navItems)[number][0]>("dashboard");
  const [authStatus, setAuthStatus] = useState<"loading" | "guest" | "authenticated">("loading");
  const [user, setUser] = useState<User | null>(null);
  const [authMode, setAuthMode] = useState<AuthMode>("login");
  const [authForm, setAuthForm] = useState({ username: "", email: "", password: "", confirmPassword: "" });
  const [passwordResetToken, setPasswordResetToken] = useState("");
  const [authMessage, setAuthMessage] = useState("");
  const [pendingVerificationEmail, setPendingVerificationEmail] = useState("");
  const [authBusy, setAuthBusy] = useState(false);
  const [online, setOnline] = useState(false);
  const [payload, setPayload] = useState("");
  const [result, setResult] = useState<Scan | null>(null);
  const [history, setHistory] = useState<Scan[]>([]);
  const [stats, setStats] = useState<Stats>(emptyStats);
  const [iocs, setIocs] = useState<Ioc[]>([]);
  const [users, setUsers] = useState<UserSummary[]>([]);
  const [activity, setActivity] = useState<Activity[]>([]);
  const [selectedUserId, setSelectedUserId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [riskAlert, setRiskAlert] = useState<Scan | null>(null);
  const [cameraOn, setCameraOn] = useState(false);
  const [resolveRedirects, setResolveRedirects] = useState(true);
  const [expectedLabel, setExpectedLabel] = useState("");
  const [iocDraft, setIocDraft] = useState({ indicator: "", indicatorType: "domain", severity: "high", source: "Manual research entry" });
  const [iocBusy, setIocBusy] = useState(false);
  const [iocAction, setIocAction] = useState<{ id: string; kind: "approve" | "reject" | "delete" } | null>(null);
  const [iocMessage, setIocMessage] = useState("");
  const videoRef = useRef<HTMLVideoElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const frameRef = useRef<number | null>(null);
  const scanLockRef = useRef(false);
  const fallbackScanCounterRef = useRef(0);
  const scanCandidateRef = useRef<{ value: string; firstSeen: number; lastSeen: number; confirmations: number } | null>(null);

  const refresh = useCallback(async () => {
    try {
      const isAdmin = user?.role === "admin";
      const activityPath = `/api/activity?limit=100${isAdmin && selectedUserId ? `&userId=${encodeURIComponent(selectedUserId)}` : ""}`;
      const [healthResponse, scansResponse, statsResponse, activityResponse, iocsResponse, usersResponse] = await Promise.all([
        apiFetch("/api/health"),
        apiFetch("/api/scans?limit=50"),
        apiFetch("/api/stats"),
        apiFetch(activityPath),
        apiFetch("/api/iocs"),
        isAdmin ? apiFetch("/api/users") : Promise.resolve(null),
      ]);
      setOnline(healthResponse.ok);
      if (scansResponse.status === 401) { setUser(null); setAuthStatus("guest"); return; }
      if (scansResponse.ok) setHistory((await scansResponse.json()).scans);
      if (statsResponse.ok) setStats(await statsResponse.json());
      if (activityResponse.ok) setActivity((await activityResponse.json()).activity);
      if (iocsResponse?.ok) setIocs((await iocsResponse.json()).iocs);
      if (usersResponse?.ok) setUsers((await usersResponse.json()).users);
    } catch { setOnline(false); }
  }, [selectedUserId, user?.role]);

  async function showUserActivity(userId: string | null) {
    setSelectedUserId(userId);
    const response = await apiFetch(`/api/activity?limit=100${userId ? `&userId=${encodeURIComponent(userId)}` : ""}`);
    if (response.ok) setActivity((await response.json()).activity);
  }

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void (async () => {
        const verificationToken = new URLSearchParams(window.location.search).get("verify");
        const resetToken = new URLSearchParams(window.location.search).get("reset");
        if (resetToken) {
          setPasswordResetToken(resetToken);
          setAuthMode("reset");
          setAuthStatus("guest");
          return;
        }
        if (verificationToken) {
          try {
            const response = await apiFetch("/api/auth/verify", {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ token: verificationToken }),
            });
            const body = await response.json();
            window.history.replaceState({}, "", window.location.pathname);
            if (!response.ok) throw new Error(body.error || "Email verification failed.");
            setUser(body.user); setAuthStatus("authenticated"); setView("dashboard");
            return;
          } catch (error) {
            setAuthMessage(error instanceof Error ? error.message : "Email verification failed.");
            setAuthStatus("guest");
            return;
          }
        }
        try {
          const response = await apiFetch("/api/auth/me");
          if (!response.ok) { setAuthStatus("guest"); return; }
          const body = await response.json();
          setUser(body.user); setAuthStatus("authenticated");
        } catch { setAuthStatus("guest"); }
      })();
    }, 0);
    return () => window.clearTimeout(timer);
  }, []);

  useEffect(() => {
    if (authStatus !== "authenticated") return;
    const timer = window.setTimeout(() => { void refresh(); }, 0);
    return () => window.clearTimeout(timer);
  }, [authStatus, refresh]);

  const stopCamera = useCallback(() => {
    if (frameRef.current) cancelAnimationFrame(frameRef.current);
    streamRef.current?.getTracks().forEach((track) => track.stop());
    streamRef.current = null; scanLockRef.current = false; scanCandidateRef.current = null; setCameraOn(false);
  }, []);
  useEffect(() => () => stopCamera(), [stopCamera]);

  async function submitPayload(value: string, source: string) {
    if (!value.trim()) { setMessage("Paste or scan a QR payload first."); return; }
    setBusy(true); setMessage("");
    try {
      const response = await apiFetch("/api/analyze", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ payload: value.trim(), source, resolveRedirects, expectedLabel: expectedLabel || null }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "The analysis could not be completed.");
      setResult(body); setPayload(value.trim()); setOnline(true);
      if (body.threatReport?.required) {
        setRiskAlert(body);
        const queued = body.threatReport.queuedIndicators?.length || 0;
        setMessage(body.threatReport.emailSent
          ? `Security alert emailed and ${queued} indicator${queued === 1 ? "" : "s"} queued for administrator review.`
          : `${queued} indicator${queued === 1 ? "" : "s"} queued for administrator review. Alert email was not sent; ask an administrator to check the alert settings.`);
      }
      await refresh();
    } catch (error) { setMessage(error instanceof Error ? error.message : "The local analysis service is unavailable."); }
    finally { setBusy(false); }
  }

  async function detectCanvas(canvas: HTMLCanvasElement, scanFallbackRegions = true) {
    type DetectedBarcode = { rawValue: string; boundingBox?: { x: number; y: number; width: number; height: number }; cornerPoints?: { x: number; y: number }[] };
    const Detector = (window as unknown as { BarcodeDetector?: new (input: { formats: string[] }) => { detect(source: CanvasImageSource): Promise<DetectedBarcode[]> } }).BarcodeDetector;
    const detector = Detector ? new Detector({ formats: ["qr_code"] }) : null;
    let nativeFound: DetectedBarcode[] = [];
    let nativeValue = "";
    if (detector) {
      try {
        nativeFound = await detector.detect(canvas);
      } catch { /* Continue with the local pixel decoder. */ }
      if (nativeFound.length > 1) throw new Error(MULTIPLE_QR_MESSAGE);
      nativeValue = nativeFound[0]?.rawValue || "";
    }
    const context = canvas.getContext("2d", { willReadFrequently: true });
    if (!context) return nativeValue;
    const pixels = context.getImageData(0, 0, canvas.width, canvas.height);
    if (scanFallbackRegions && countVisibleQrCodes(pixels.data, pixels.width, pixels.height) > 1) throw new Error(MULTIPLE_QR_MESSAGE);
    const firstCode = jsQR(pixels.data, pixels.width, pixels.height, { inversionAttempts: "attemptBoth" });
    type LocatedCode = { data: string; left: number; right: number; top: number; bottom: number };
    const locatedCodes: LocatedCode[] = [];
    const addLocatedCode = (data: string, points: { x: number; y: number }[], offsetLeft = 0, offsetTop = 0) => {
      const candidate: LocatedCode = {
        data,
        left: offsetLeft + Math.min(...points.map(({ x }) => x)),
        right: offsetLeft + Math.max(...points.map(({ x }) => x)),
        top: offsetTop + Math.min(...points.map(({ y }) => y)),
        bottom: offsetTop + Math.max(...points.map(({ y }) => y)),
      };
      const duplicate = locatedCodes.some((existing) => {
        const overlapWidth = Math.max(0, Math.min(existing.right, candidate.right) - Math.max(existing.left, candidate.left));
        const overlapHeight = Math.max(0, Math.min(existing.bottom, candidate.bottom) - Math.max(existing.top, candidate.top));
        const overlapArea = overlapWidth * overlapHeight;
        const existingArea = (existing.right - existing.left) * (existing.bottom - existing.top);
        const candidateArea = (candidate.right - candidate.left) * (candidate.bottom - candidate.top);
        return overlapArea > Math.min(existingArea, candidateArea) * 0.5;
      });
      if (!duplicate) locatedCodes.push(candidate);
      if (locatedCodes.length > 1) throw new Error(MULTIPLE_QR_MESSAGE);
    };
    const nativeValues = new Set(nativeFound.map(({ rawValue }) => rawValue).filter(Boolean));
    const addNativeCode = (code: DetectedBarcode, offsetLeft = 0, offsetTop = 0) => {
      if (code.rawValue) nativeValues.add(code.rawValue);
      if (nativeValues.size > 1) throw new Error(MULTIPLE_QR_MESSAGE);
      const points = code.cornerPoints?.length
        ? code.cornerPoints
        : code.boundingBox
          ? [
              { x: code.boundingBox.x, y: code.boundingBox.y },
              { x: code.boundingBox.x + code.boundingBox.width, y: code.boundingBox.y },
              { x: code.boundingBox.x + code.boundingBox.width, y: code.boundingBox.y + code.boundingBox.height },
              { x: code.boundingBox.x, y: code.boundingBox.y + code.boundingBox.height },
            ]
          : [];
      if (points.length) addLocatedCode(code.rawValue, points, offsetLeft, offsetTop);
    };

    nativeFound.forEach((code) => addNativeCode(code));

    if (firstCode) {
      addLocatedCode(firstCode.data, [
        firstCode.location.topLeftCorner,
        firstCode.location.topRightCorner,
        firstCode.location.bottomRightCorner,
        firstCode.location.bottomLeftCorner,
      ]);
    }

    // Some mobile BarcodeDetector implementations return only their strongest
    // result. Verify overlapping regions before accepting that single result.
    if (scanFallbackRegions || nativeValue) {
      const verticalWidth = Math.ceil(pixels.width * 0.6);
      const horizontalHeight = Math.ceil(pixels.height * 0.6);
      const focusedWidth = Math.ceil(pixels.width * 0.45);
      const focusedHeight = Math.ceil(pixels.height * 0.45);
      const regions = [
        { left: 0, top: 0, width: verticalWidth, height: pixels.height },
        { left: pixels.width - verticalWidth, top: 0, width: verticalWidth, height: pixels.height },
        { left: 0, top: 0, width: pixels.width, height: horizontalHeight },
        { left: 0, top: pixels.height - horizontalHeight, width: pixels.width, height: horizontalHeight },
        ...[0, 0.275, 0.55].map((position) => ({ left: Math.round(pixels.width * position), top: 0, width: focusedWidth, height: pixels.height })),
        ...[0, 0.275, 0.55].map((position) => ({ left: 0, top: Math.round(pixels.height * position), width: pixels.width, height: focusedHeight })),
        { left: 0, top: 0, width: verticalWidth, height: horizontalHeight },
        { left: pixels.width - verticalWidth, top: 0, width: verticalWidth, height: horizontalHeight },
        { left: 0, top: pixels.height - horizontalHeight, width: verticalWidth, height: horizontalHeight },
        { left: pixels.width - verticalWidth, top: pixels.height - horizontalHeight, width: verticalWidth, height: horizontalHeight },
      ];
      for (const region of regions) {
        const regionPixels = new Uint8ClampedArray(region.width * region.height * 4);
        for (let y = 0; y < region.height; y += 1) {
          const sourceStart = ((region.top + y) * pixels.width + region.left) * 4;
          regionPixels.set(pixels.data.subarray(sourceStart, sourceStart + region.width * 4), y * region.width * 4);
        }
        const code = jsQR(regionPixels, region.width, region.height, { inversionAttempts: "attemptBoth" });
        if (!code) continue;
        const points = [code.location.topLeftCorner, code.location.topRightCorner, code.location.bottomRightCorner, code.location.bottomLeftCorner];
        addLocatedCode(code.data, points, region.left, region.top);
      }

      // Some phones expose only one full-frame barcode. Scan overlapping
      // quadrants with the native detector to isolate any additional codes.
      if (detector && nativeValue) {
        for (const region of regions.slice(-4)) {
          const crop = document.createElement("canvas");
          crop.width = region.width; crop.height = region.height;
          crop.getContext("2d")?.drawImage(canvas, region.left, region.top, region.width, region.height, 0, 0, region.width, region.height);
          let regionalNativeCodes: DetectedBarcode[] = [];
          try {
            regionalNativeCodes = await detector.detect(crop);
          } catch { /* The pixel decoder above remains available. */ }
          regionalNativeCodes.forEach((code) => addNativeCode(code, region.left, region.top));
        }
      }
    }

    if (firstCode) {
      // Mask the first result and decode again as an additional check for a
      // second code that may not have been isolated by the regional scans.
      const maskedPixels = new Uint8ClampedArray(pixels.data);
      const corners = [firstCode.location.topLeftCorner, firstCode.location.topRightCorner, firstCode.location.bottomRightCorner, firstCode.location.bottomLeftCorner];
      const padding = 8;
      const left = Math.max(0, Math.floor(Math.min(...corners.map(({ x }) => x)) - padding));
      const right = Math.min(pixels.width - 1, Math.ceil(Math.max(...corners.map(({ x }) => x)) + padding));
      const top = Math.max(0, Math.floor(Math.min(...corners.map(({ y }) => y)) - padding));
      const bottom = Math.min(pixels.height - 1, Math.ceil(Math.max(...corners.map(({ y }) => y)) + padding));
      for (let y = top; y <= bottom; y += 1) {
        for (let x = left; x <= right; x += 1) {
          const offset = (y * pixels.width + x) * 4;
          maskedPixels[offset] = 255;
          maskedPixels[offset + 1] = 255;
          maskedPixels[offset + 2] = 255;
          maskedPixels[offset + 3] = 255;
        }
      }
      const secondCode = jsQR(maskedPixels, pixels.width, pixels.height, { inversionAttempts: "attemptBoth" });
      if (secondCode) throw new Error(MULTIPLE_QR_MESSAGE);
    }
    return nativeValue || locatedCodes[0]?.data || "";
  }

  async function scanFrame() {
    const video = videoRef.current, canvas = canvasRef.current;
    if (!video || !canvas || !streamRef.current || scanLockRef.current) return;
    if (video.readyState >= 2 && video.videoWidth) {
      const scale = Math.min(1, 960 / video.videoWidth);
      canvas.width = Math.round(video.videoWidth * scale); canvas.height = Math.round(video.videoHeight * scale);
      canvas.getContext("2d", { willReadFrequently: true })?.drawImage(video, 0, 0, canvas.width, canvas.height);
      try {
        const value = await detectCanvas(canvas, Boolean(scanCandidateRef.current) || fallbackScanCounterRef.current++ % 4 === 0);
        const now = performance.now();
        const candidate = scanCandidateRef.current;
        if (value) {
          if (candidate && candidate.value !== value) throw new Error(MULTIPLE_QR_MESSAGE);
          if (!candidate) {
            scanCandidateRef.current = { value, firstSeen: now, lastSeen: now, confirmations: 1 };
          } else {
            candidate.lastSeen = now; candidate.confirmations += 1;
            if (candidate.confirmations >= 2 && now - candidate.firstSeen >= 700) {
              scanLockRef.current = true; stopCamera(); await submitPayload(value, "camera"); return;
            }
          }
        } else if (candidate && now - candidate.lastSeen > 1200) {
          scanCandidateRef.current = null;
        }
      } catch (error) { setMessage(error instanceof Error ? error.message : "Camera scan failed."); stopCamera(); return; }
    }
    frameRef.current = requestAnimationFrame(scanFrame);
  }

  async function startCamera() {
    setMessage("");
    fallbackScanCounterRef.current = 0;
    scanCandidateRef.current = null;
    if (!navigator.mediaDevices?.getUserMedia) { setMessage("Camera access is not supported by this browser."); return; }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: "environment" } }, audio: false });
      streamRef.current = stream; setCameraOn(true);
      if (videoRef.current) { videoRef.current.srcObject = stream; await videoRef.current.play(); frameRef.current = requestAnimationFrame(scanFrame); }
    } catch { setMessage("Camera permission was not granted. You can upload an image or paste its payload instead."); stopCamera(); }
  }

  async function handleImage(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]; if (!file) return; setMessage("");
    try {
      const bitmap = await createImageBitmap(file), canvas = canvasRef.current; if (!canvas) return;
      canvas.width = bitmap.width; canvas.height = bitmap.height;
      canvas.getContext("2d", { willReadFrequently: true })?.drawImage(bitmap, 0, 0); bitmap.close();
      const value = await detectCanvas(canvas); if (!value) throw new Error("No readable QR code was found in that image.");
      await submitPayload(value, "upload");
    } catch (error) { setMessage(error instanceof Error ? error.message : "The QR image could not be read."); }
    finally { event.target.value = ""; }
  }

  async function addIndicator(event: FormEvent) {
    event.preventDefault(); if (!iocDraft.indicator.trim()) return;
    setIocBusy(true); setIocMessage("");
    try {
      const response = await apiFetch("/api/iocs", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ ...iocDraft, indicator: iocDraft.indicator.trim() }) });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "IoC could not be saved.");
      setIocDraft({ ...iocDraft, indicator: "" });
      setIocMessage(body.alreadyActive ? "This indicator is already approved and active." : body.pendingReview ? "Submitted for administrator review." : "Threat indicator saved.");
      await refresh();
    } catch (error) { setIocMessage(error instanceof Error ? error.message : "IoC could not be saved."); }
    finally { setIocBusy(false); }
  }

  async function deleteIndicator(ioc: Ioc) {
    if (user?.role !== "admin" || !window.confirm(`Delete the threat indicator “${ioc.indicator}”?`)) return;
    setIocAction({ id: ioc.id, kind: "delete" }); setIocMessage("");
    try {
      const response = await apiFetch(`/api/iocs/${encodeURIComponent(ioc.id)}`, { method: "DELETE" });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "Threat indicator could not be deleted.");
      setIocs((current) => current.filter((item) => item.id !== ioc.id));
      setIocMessage("Threat indicator deleted.");
      await refresh();
    } catch (error) { setIocMessage(error instanceof Error ? error.message : "Threat indicator could not be deleted."); }
    finally { setIocAction(null); }
  }

  async function reviewIndicator(ioc: Ioc, action: "approve" | "reject") {
    if (user?.role !== "admin") return;
    if (action === "reject" && !window.confirm(`Reject and remove “${ioc.indicator}”?`)) return;
    const pastTenseAction = action === "approve" ? "approved" : "rejected";
    setIocAction({ id: ioc.id, kind: action }); setIocMessage("");
    try {
      const response = await apiFetch(`/api/iocs/${encodeURIComponent(ioc.id)}`, {
        method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify({ action }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || `Threat indicator could not be ${pastTenseAction}.`);
      setIocMessage(action === "approve" ? "Threat indicator approved." : "Threat indicator rejected.");
      await refresh();
    } catch (error) { setIocMessage(error instanceof Error ? error.message : `Threat indicator could not be ${pastTenseAction}.`); }
    finally { setIocAction(null); }
  }

  async function submitAuthentication(event: FormEvent) {
    event.preventDefault(); setAuthMessage("");
    if (authMode === "register") {
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(authForm.email.trim())) { setAuthMessage("Enter a valid email address."); return; }
      if (authForm.password !== authForm.confirmPassword) { setAuthMessage("Passwords do not match."); return; }
    }
    setAuthBusy(true);
    try {
      const response = await apiFetch(`/api/auth/${authMode}`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: authForm.email, password: authForm.password }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "Authentication failed.");
      if (body.verificationRequired) {
        setPendingVerificationEmail(body.email || authForm.email.trim());
        setAuthMode("login");
        setAuthMessage(body.emailSent
          ? `We sent a verification link to ${body.email}. Open it before signing in.`
          : `Your account is pending verification, but email delivery is not configured. Ask the administrator to configure the email provider, then resend the link.`);
        setAuthForm({ username: "", email: body.email || authForm.email, password: "", confirmPassword: "" });
        return;
      }
      setUser(body.user); setAuthStatus("authenticated"); setView("dashboard");
      setPendingVerificationEmail("");
      setAuthForm({ username: "", email: "", password: "", confirmPassword: "" });
    } catch (error) { setAuthMessage(error instanceof Error ? error.message : "Authentication failed."); }
    finally { setAuthBusy(false); }
  }

  async function requestPasswordReset(event: FormEvent) {
    event.preventDefault();
    const email = authForm.email.trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { setAuthMessage("Enter your registered email address."); return; }
    setAuthBusy(true); setAuthMessage("");
    try {
      const response = await apiFetch("/api/auth/forgot-password", {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "Password reset could not be requested.");
      setAuthMessage(body.deliveryConfigured
        ? "If an eligible account uses that email, a password reset link has been sent."
        : "The request was accepted, but email delivery is not configured. Contact the administrator.");
    } catch (error) { setAuthMessage(error instanceof Error ? error.message : "Password reset could not be requested."); }
    finally { setAuthBusy(false); }
  }

  async function submitPasswordReset(event: FormEvent) {
    event.preventDefault(); setAuthMessage("");
    if (authForm.password !== authForm.confirmPassword) { setAuthMessage("Passwords do not match."); return; }
    setAuthBusy(true);
    try {
      const response = await apiFetch("/api/auth/reset-password", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: passwordResetToken, password: authForm.password }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "Password could not be reset.");
      window.history.replaceState({}, "", window.location.pathname);
      setPasswordResetToken(""); setAuthMode("login");
      setAuthForm({ username: "", email: "", password: "", confirmPassword: "" });
      setAuthMessage("Password updated. You can now sign in with your new password.");
    } catch (error) { setAuthMessage(error instanceof Error ? error.message : "Password could not be reset."); }
    finally { setAuthBusy(false); }
  }

  async function resendVerification() {
    const email = pendingVerificationEmail || authForm.email.trim();
    if (!email) { setAuthMessage("Enter your registered email address first."); return; }
    setAuthBusy(true); setAuthMessage("");
    try {
      const response = await apiFetch("/api/auth/resend-verification", {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "Verification email could not be requested.");
      setPendingVerificationEmail(email);
      setAuthMessage(body.deliveryConfigured
        ? `If ${email} belongs to an unverified account, a new verification link has been sent.`
        : "The request was accepted, but email delivery is not configured. Ask the administrator to configure the email provider.");
    } catch (error) { setAuthMessage(error instanceof Error ? error.message : "Verification email could not be requested."); }
    finally { setAuthBusy(false); }
  }

  async function logout() {
    await apiFetch("/api/auth/logout", { method: "POST" });
    stopCamera(); setUser(null); setAuthStatus("guest"); setHistory([]); setStats(emptyStats); setIocs([]); setUsers([]); setActivity([]); setSelectedUserId(null); setResult(null); setIocMessage("");
  }

  if (authStatus === "loading") return <AuthLoading />;
  if (authStatus === "guest") return <AuthScreen mode={authMode} form={authForm} message={authMessage} pendingVerificationEmail={pendingVerificationEmail} busy={authBusy} onModeChange={(mode) => { setAuthMode(mode); setAuthMessage(""); }} onFormChange={setAuthForm} onSubmit={authMode === "forgot" ? requestPasswordReset : authMode === "reset" ? submitPasswordReset : submitAuthentication} onResendVerification={resendVerification} />;
  const visibleNavItems = navItems;
  const activeIocs = iocs.filter((ioc) => Boolean(ioc.active));
  const pendingIocs = iocs.filter((ioc) => !ioc.active);

  return (
    <main className="app-shell">
      <header className="topbar">
        <button className="brand" onClick={() => setView("scan")} aria-label="Open scanner"><span className="brand-mark"><span>Q</span></span><span><strong>QRBased</strong><small>Sentinel</small></span></button>
        <nav className="desktop-nav" aria-label="Main navigation">{visibleNavItems.map(([key, label]) => <button key={key} className={view === key ? "active" : ""} onClick={() => setView(key)}>{label}</button>)}</nav>
        <div className="account-area"><div className={`service-state ${online ? "online" : "offline"}`}><span />{online ? "Protection active" : "API offline"}</div><button className="account-button" onClick={logout} title="Sign out"><span>{user?.username.slice(0, 1).toUpperCase()}</span><div><strong>{user?.username}</strong><small>{user?.role}</small></div><b>↪</b></button></div>
      </header>

      {view === "dashboard" && <Dashboard user={user!} stats={stats} history={history} users={users} activity={activity} selectedUserId={selectedUserId} onSelectUser={showUserActivity} onUsersChanged={refresh} onOpenScanner={() => setView("scan")} onOpenHistory={() => setView("history")} onOpenScan={(scan) => { setResult(scan); setView("scan"); }} />}

      {view === "scan" && <div className="page scanner-page">
        <section className="intro-row"><div><p className="eyebrow">SCAN-TIME PAYMENT DEFENSE</p><h1>Know what’s behind<br />the code <em>before</em> you pay.</h1><p className="lead">Decode, inspect, and risk-score QR payment payloads without opening their destination.</p></div><div className="privacy-note"><span className="lock-dot">◆</span><div><strong>Privacy-first analysis</strong><small>No credentials. No payments. Suspicious links stay closed.</small></div></div></section>
        <section className="scanner-grid">
          <div className="scan-card">
            <div className="card-heading"><div><span className="step">01</span><h2>Capture a QR code</h2></div></div>
            <div className={`camera-stage ${cameraOn ? "live" : ""}`}><video ref={videoRef} muted playsInline />{!cameraOn && <div className="camera-empty"><div className="scan-symbol"><i /><i /><i /><i /><span /></div><strong>Ready to inspect</strong><p>Position a payment QR inside the frame or upload a clear image.</p></div>}<div className="scan-corners"><i /><i /><i /><i /></div>{cameraOn && <div className="scan-line" />}{message === MULTIPLE_QR_MESSAGE && <div className="camera-warning" role="alert"><span>!</span><div><strong>Multiple QR codes detected</strong><p>{MULTIPLE_QR_MESSAGE}</p></div></div>}</div>
            <canvas ref={canvasRef} className="hidden-canvas" />
            <div className="capture-actions"><button className="primary-action" onClick={cameraOn ? stopCamera : startCamera}>{cameraOn ? "Stop camera" : "Open camera"}</button><label className="secondary-action">Upload image<input type="file" accept="image/*" onChange={handleImage} /></label></div>
            <div className="divider"><span>or inspect decoded content</span></div>
            <textarea value={payload} onChange={(event) => setPayload(event.target.value)} placeholder="Paste a URL, deep link, or EMV payment payload…" aria-label="Decoded QR payload" />
            <div className="analysis-options"><label><input type="checkbox" checked={resolveRedirects} onChange={(event) => setResolveRedirects(event.target.checked)} /> Check redirect chain</label><label>Expected label<select value={expectedLabel} onChange={(event) => setExpectedLabel(event.target.value)}><option value="">Not labeled</option><option>Safe</option><option>Suspicious</option><option>Malicious</option></select></label></div>
            <button className="analyze-button" disabled={busy} onClick={() => submitPayload(payload, "manual")}>{busy ? "Analyzing safely…" : "Analyze payload"}<span>→</span></button>{message && message !== MULTIPLE_QR_MESSAGE && <p className="form-message" role="alert">{message}</p>}
          </div>
          <div className="result-panel">
            <div className="card-heading"><div><span className="step">02</span><h2>Risk assessment</h2></div>{result && <span className="latency">{result.latencyMs.toFixed(0)} ms</span>}</div>
            {!result ? <div className="empty-result"><div className="radar"><span /><i /><i /><i /></div><h3>Awaiting a QR payload</h3><p>Your explainable result will appear here. The system never opens the scanned destination automatically.</p><div className="demo-row"><span>Try a controlled sample:</span><button onClick={() => submitPayload("https://pay.example.com/checkout?amount=100", "sample")}>Safe</button><button onClick={() => submitPayload("http://bit.ly/verify-wallet?redirect=https%3A%2F%2Fphishing.test", "sample")}>Suspicious</button><button onClick={() => submitPayload("https://malicious.example/collect?login=verify", "sample")}>Malicious</button></div></div> :
              <div className={`result-content ${result.classification.toLowerCase()}`}>
                <div className="score-row"><div className="score-ring" style={{ "--score": `${result.riskScore * 3.6}deg` } as React.CSSProperties}><div><strong>{result.riskScore}</strong><span>/ 100</span></div></div><div><p className="result-label">RISK CLASSIFICATION</p><h3>{result.classification}</h3><p>{result.recommendation}</p></div></div>
                <div className="payload-summary"><span>{result.payloadType.replaceAll("_", " ")}</span><strong>{result.domain || shortText(result.payloadPreview, 56)}</strong><small>SHA-256 recorded · destination not opened</small></div>
                {result.paymentContext && <div className="payment-facts"><div><span>Format</span><strong>{result.paymentContext.format}</strong></div><div><span>Merchant</span><strong>{result.paymentContext.merchantName || "Not supplied"}</strong></div><div><span>Amount</span><strong>{result.paymentContext.amount || "Not fixed"}</strong></div><div><span>Checksum</span><strong>{result.paymentContext.validCrc ? "Valid" : "Invalid"}</strong></div></div>}
                <div className="indicator-heading"><h4>Why this score</h4><span>{result.indicators.length} indicator{result.indicators.length === 1 ? "" : "s"}</span></div>
                <div className="indicator-list">{result.indicators.length ? result.indicators.map((item) => <article key={item.id} className={`indicator ${item.severity}`}><span className="indicator-points">+{item.score}</span><div><strong>{item.title}</strong><p>{item.detail}</p><code>{shortText(item.evidence, 72)}</code></div></article>) : <article className="indicator clear"><span className="indicator-points">✓</span><div><strong>No high-risk indicators</strong><p>The payload passed the current local checks. Always confirm the merchant and amount.</p></div></article>}</div>
                {result.redirectChain.length > 0 && <details className="technical"><summary>Redirect evidence</summary>{result.redirectChain.map((hop, index) => <div key={`${hop.url}-${index}`}><span>{hop.status}</span><code>{hop.url}</code></div>)}</details>}
              </div>}
          </div>
        </section>
        <section className="protection-strip"><div><span>1</span><strong>Decode</strong><small>Read payload safely</small></div><b>→</b><div><span>2</span><strong>Validate</strong><small>Check payment context</small></div><b>→</b><div><span>3</span><strong>Enrich</strong><small>Match CTI and IoCs</small></div><b>→</b><div><span>4</span><strong>Explain</strong><small>Score every signal</small></div></section>
      </div>}

      {view === "history" && <div className="page data-page">
        <div className="page-title"><div><h1>Scan history</h1><p>Technical results are stored for repeatable evaluation. Full payloads are not displayed.</p></div><button className="primary-action" onClick={() => setView("scan")}>New scan</button></div>
        <div className="summary-cards"><Metric label="Total scans" value={stats.total} /><Metric label="Safe" value={stats.safe} tone="safe" /><Metric label="Suspicious" value={stats.suspicious} tone="suspicious" /><Metric label="Malicious" value={stats.malicious} tone="malicious" /></div>
        <div className="table-card"><div className="table-head"><span>Result</span><span>Payload / destination</span><span>Indicators</span><span>Latency</span><span>Analyzed</span></div>{history.length ? history.map((scan) => <button className="history-row" key={scan.id} onClick={() => { setResult(scan); setView("scan"); }}><span><StatusPill value={scan.classification} /><b>{scan.riskScore}/100</b></span><span><strong>{scan.domain || shortText(scan.payloadPreview)}</strong><small>{scan.username ? `${scan.username} · ` : ""}{scan.payloadType.replaceAll("_", " ")}</small></span><span>{scan.indicators.length}</span><span>{scan.latencyMs.toFixed(0)} ms</span><span>{new Date(scan.createdAt).toLocaleString()}</span></button>) : <div className="empty-table">No scans recorded yet. Analyze a controlled sample to begin.</div>}</div>
      </div>}

      {view === "intel" && <div className="page data-page">
        <div className="page-title"><div><h1>Threat intelligence</h1><p>User-submitted indicators require administrator approval before they can affect scan results.</p></div><span className="research-badge">{activeIocs.length} active IoCs</span></div>
        <div className="intel-grid">
          <form className="panel ioc-form" onSubmit={addIndicator}>
            <div className="panel-title"><div><p className="eyebrow">NEW INDICATOR</p><h2>Submit threat intelligence</h2></div></div>
            <label>Indicator<input required maxLength={2048} value={iocDraft.indicator} onChange={(event) => setIocDraft({ ...iocDraft, indicator: event.target.value })} placeholder="domain.example, full URL, or IP address" /></label>
            <div className="form-row"><label>Type<select value={iocDraft.indicatorType} onChange={(event) => setIocDraft({ ...iocDraft, indicatorType: event.target.value })}><option value="domain">Domain</option><option value="url">URL</option><option value="ip">IP address</option></select></label><label>Severity<select value={iocDraft.severity} onChange={(event) => setIocDraft({ ...iocDraft, severity: event.target.value })}><option>critical</option><option>high</option><option>medium</option></select></label></div>
            <label>Source<input required maxLength={160} value={iocDraft.source} onChange={(event) => setIocDraft({ ...iocDraft, source: event.target.value })} /></label>
            <button className="analyze-button" disabled={iocBusy}>{iocBusy ? "Saving…" : user?.role === "admin" ? "Save indicator" : "Submit for review"}<span>＋</span></button>
            {iocMessage ? <p className="form-message" role="status">{iocMessage}</p> : null}
          </form>
          <div className="intel-column">
            {user?.role === "admin" ? <section className="panel pending-panel">
              <div className="panel-title"><div><p className="eyebrow">PENDING REVIEW</p><h2>User submissions</h2></div><span>{pendingIocs.length} pending</span></div>
              <div className="ioc-list pending-list">{pendingIocs.map((ioc) => <article className="review-controls" key={ioc.id}><span className={`severity-dot ${ioc.severity}`} /><div><strong>{ioc.indicator}</strong><small>{ioc.indicator_type} · {ioc.source}</small><small className="ioc-contributor">Contributor: {ioc.contributor_username || "System / legacy"}</small></div><b>{ioc.confidence}%</b><div className="ioc-actions"><button className="ioc-approve" type="button" disabled={iocAction?.id === ioc.id} onClick={() => void reviewIndicator(ioc, "approve")} aria-label={`Approve ${ioc.indicator}`}>{iocAction?.id === ioc.id && iocAction.kind === "approve" ? "Approving…" : "Approve"}</button><button className="ioc-reject" type="button" disabled={iocAction?.id === ioc.id} onClick={() => void reviewIndicator(ioc, "reject")} aria-label={`Reject ${ioc.indicator}`}>{iocAction?.id === ioc.id && iocAction.kind === "reject" ? "Rejecting…" : "Reject"}</button></div></article>)}{pendingIocs.length === 0 ? <p className="empty-iocs">No indicators awaiting review.</p> : null}</div>
            </section> : null}
            <section className="panel">
              <div className="panel-title"><div><p className="eyebrow">ACTIVE FEED</p><h2>Indicators of Compromise</h2></div><span>{activeIocs.length} approved</span></div>
              <div className="ioc-list">{activeIocs.map((ioc) => <article className={user?.role === "admin" ? "admin-controls" : ""} key={ioc.id}><span className={`severity-dot ${ioc.severity}`} /><div><strong>{ioc.indicator}</strong><small>{ioc.indicator_type} · {ioc.source}</small><small className="ioc-contributor">Contributor: {ioc.contributor_username || "System / legacy"}</small></div><b>{ioc.confidence}%</b>{user?.role === "admin" ? <button className="ioc-delete" type="button" disabled={iocAction?.id === ioc.id} onClick={() => void deleteIndicator(ioc)} aria-label={`Delete ${ioc.indicator}`}>{iocAction?.id === ioc.id && iocAction.kind === "delete" ? "Deleting…" : "Delete"}</button> : null}</article>)}{activeIocs.length === 0 ? <p className="empty-iocs">No active threat indicators.</p> : null}</div>
            </section>
          </div>
        </div>
      </div>}

      {riskAlert && <div className={`risk-alert-backdrop ${riskAlert.classification.toLowerCase()}`} role="presentation">
        <section className="risk-alert-modal" role="alertdialog" aria-modal="true" aria-labelledby="risk-alert-title" aria-describedby="risk-alert-description">
          <div className="risk-alert-icon" aria-hidden="true">!</div>
          <p className="eyebrow">AUTOMATIC SECURITY REPORT</p>
          <h2 id="risk-alert-title">{riskAlert.classification} QR code detected</h2>
          <p id="risk-alert-description">{riskAlert.threatReport?.emailSent
            ? `This ${riskAlert.classification.toLowerCase()} QR result was automatically reported by email to the DICT/community recipient configured by the administrator under Email Reporting.`
            : `This ${riskAlert.classification.toLowerCase()} QR result was queued for administrator review, but the alert email could not be delivered. Please notify the administrator to check Email Reporting.`}</p>
          <div className={`risk-alert-delivery ${riskAlert.threatReport?.emailSent ? "sent" : "failed"}`}>
            <span aria-hidden="true">{riskAlert.threatReport?.emailSent ? "✓" : "!"}</span>
            <div><strong>{riskAlert.threatReport?.emailSent ? "Report email sent" : "Email delivery needs attention"}</strong><small>Risk score: {riskAlert.riskScore}/100</small></div>
          </div>
          <button className="risk-alert-close" type="button" autoFocus onClick={() => setRiskAlert(null)}>I understand</button>
        </section>
      </div>}

      <nav className="mobile-nav" aria-label="Mobile navigation">{visibleNavItems.map(([key, label]) => <button key={key} className={view === key ? "active" : ""} onClick={() => setView(key)}><span>{key === "dashboard" ? "▦" : key === "scan" ? "⌁" : key === "history" ? "◷" : "◇"}</span>{label.split(" ")[0]}</button>)}</nav>
      <footer><span>QRBased Sentinel · Payment QR security</span><span>No financial transactions are processed.</span></footer>
    </main>
  );
}

const activityLabels: Record<string, string> = {
  registration_pending: "Registered and is awaiting email verification",
  verification_resent: "Requested another verification email",
  email_verified: "Verified an email address",
  account_created: "Created an account",
  signed_in: "Signed in",
  signed_out: "Signed out",
  qr_scanned: "Analyzed a QR code",
  indicator_added: "Added a threat indicator",
  indicator_submitted: "Submitted a threat indicator for review",
  indicator_duplicate: "Submitted an indicator already in the active feed",
  indicator_approved: "Approved a threat indicator",
  indicator_rejected: "Rejected a threat indicator",
  indicator_deleted: "Deleted a threat indicator",
  threat_report_queued: "Queued a risky QR report",
  alert_email_updated: "Updated the threat-alert recipient",
  user_activated: "Activated a user account",
  user_deactivated: "Deactivated a user account",
  user_archived: "Archived a user account",
  user_restored: "Restored a user account",
  user_deleted: "Deleted a user account",
};

function Dashboard({ user, stats, history, users, activity, selectedUserId, onSelectUser, onUsersChanged, onOpenScanner, onOpenHistory, onOpenScan }: {
  user: User;
  stats: Stats;
  history: Scan[];
  users: UserSummary[];
  activity: Activity[];
  selectedUserId: string | null;
  onSelectUser: (userId: string | null) => void;
  onUsersChanged: () => Promise<void>;
  onOpenScanner: () => void;
  onOpenHistory: () => void;
  onOpenScan: (scan: Scan) => void;
}) {
  const isAdmin = user.role === "admin";
  const admin = stats.admin;
  const maxDaily = Math.max(1, ...(admin?.dailyScans.map((item) => item.total) || [1]));
  const selectedUser = users.find((item) => item.id === selectedUserId);

  return <div className="page data-page dashboard-page">
    <div className="page-title"><div><p className="eyebrow">{isAdmin ? "ADMIN CONTROL CENTER" : "YOUR SECURITY ACTIVITY"}</p><h1>{isAdmin ? "System analytics" : "Your dashboard"}</h1><p>{isAdmin ? "Review every user, security scan, and account action across the platform." : "Track only your own QR scans, classifications, and recent account activity."}</p></div><button className="primary-action" onClick={onOpenScanner}>Scan a QR code</button></div>
    <div className="dashboard-kpis">
      <Metric label={isAdmin ? "All scans" : "Your scans"} value={stats.total} />
      {isAdmin ? <><Metric label="Verified users" value={admin?.totalUsers || 0} /><Metric label="Pending verification" value={admin?.pendingUsers || 0} tone="suspicious" /><Metric label="Active scanners" value={admin?.activeUsers || 0} tone="safe" /><Metric label="Scans today" value={admin?.scansToday || 0} /><Metric label="Risky results" value={stats.suspicious + stats.malicious} tone="suspicious" /></> : <><Metric label="Safe rate" value={percentage(stats.safe, stats.total)} tone="safe" /><Metric label="Safe" value={stats.safe} tone="safe" /><Metric label="Suspicious" value={stats.suspicious} tone="suspicious" /><Metric label="Malicious" value={stats.malicious} tone="malicious" /><Metric label="Average latency" value={`${stats.meanLatencyMs.toFixed(0)} ms`} /></>}
    </div>
    <div className="dashboard-grid">
      <section className="panel analytics-panel"><div className="panel-title"><div><p className="eyebrow">RISK DISTRIBUTION</p><h2>{isAdmin ? "Platform classifications" : "Your classifications"}</h2></div></div><div className="distribution-list"><div><span><b>Safe</b><small>{stats.safe} scans</small></span><i><em className="safe" style={{ width: percentage(stats.safe, stats.total) }} /></i><strong>{percentage(stats.safe, stats.total)}</strong></div><div><span><b>Suspicious</b><small>{stats.suspicious} scans</small></span><i><em className="suspicious" style={{ width: percentage(stats.suspicious, stats.total) }} /></i><strong>{percentage(stats.suspicious, stats.total)}</strong></div><div><span><b>Malicious</b><small>{stats.malicious} scans</small></span><i><em className="malicious" style={{ width: percentage(stats.malicious, stats.total) }} /></i><strong>{percentage(stats.malicious, stats.total)}</strong></div></div></section>
      <section className="panel recent-panel"><div className="panel-title"><div><p className="eyebrow">RECENT SCANS</p><h2>{isAdmin ? "Latest across all users" : "Your latest scans"}</h2></div><button onClick={onOpenHistory}>View all</button></div><div className="recent-list">{history.slice(0, 5).map((scan) => <button key={scan.id} onClick={() => onOpenScan(scan)}><StatusPill value={scan.classification} /><span><strong>{scan.domain || shortText(scan.payloadPreview, 34)}</strong><small>{isAdmin && scan.username ? `${scan.username} · ` : ""}{new Date(scan.createdAt).toLocaleString()}</small></span><b>{scan.riskScore}</b></button>)}{!history.length && <p>No scan activity yet.</p>}</div></section>
    </div>
    {isAdmin && <div className="admin-insights">
      <section className="panel volume-panel"><div className="panel-title"><div><p className="eyebrow">7-DAY ANALYTICS</p><h2>Scan volume</h2></div><strong>{admin?.scansLast7Days || 0} total</strong></div><div className="volume-chart">{admin?.dailyScans.map((item) => <div key={item.day}><span><i style={{ height: `${Math.max(6, (item.total / maxDaily) * 100)}%` }} /></span><b>{item.total}</b><small>{new Date(`${item.day}T00:00:00`).toLocaleDateString(undefined, { weekday: "short" })}</small></div>)}</div></section>
      <section className="panel top-users-panel"><div className="panel-title"><div><p className="eyebrow">USER ANALYTICS</p><h2>Top scanners</h2></div><strong>{admin?.averageScansPerUser || 0} avg/user</strong></div><div className="top-users-list">{admin?.topUsers.map((item, index) => <button key={item.id} onClick={() => onSelectUser(item.id)}><span>{index + 1}</span><div><strong>{item.username}</strong><small>{item.total} scan{item.total === 1 ? "" : "s"}</small></div><i style={{ width: percentage(item.total, Math.max(1, stats.total)) }} /></button>)}{!admin?.topUsers.length && <p>No user scans yet.</p>}</div></section>
    </div>}
    {isAdmin && <AlertSettingsPanel />}
    <div className={`activity-dashboard ${isAdmin ? "admin" : "user"}`}>
      {isAdmin && <UserDirectory users={users} selectedUserId={selectedUserId} onSelectUser={onSelectUser} onUsersChanged={onUsersChanged} />}
      <section className="panel audit-panel"><div className="panel-title"><div><p className="eyebrow">AUDIT LOG</p><h2>{isAdmin ? selectedUser ? `${selectedUser.username}'s activity` : "All user activity" : "Your recent activity"}</h2></div>{isAdmin && selectedUserId && <button onClick={() => onSelectUser(null)}>Show all</button>}</div><ActivityList activity={activity} showUser={isAdmin && !selectedUserId} /></section>
    </div>
  </div>;
}

function UserDirectory({ users, selectedUserId, onSelectUser, onUsersChanged }: {
  users: UserSummary[];
  selectedUserId: string | null;
  onSelectUser: (userId: string | null) => void;
  onUsersChanged: () => Promise<void>;
}) {
  const [busyAction, setBusyAction] = useState<{ id: string; action: string } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<UserSummary | null>(null);
  const [adminPassword, setAdminPassword] = useState("");
  const [message, setMessage] = useState("");

  async function changeStatus(target: UserSummary, action: "activate" | "deactivate" | "archive" | "restore") {
    if (["deactivate", "archive"].includes(action) && !window.confirm(`${action === "archive" ? "Archive" : "Deactivate"} ${target.username}? Their active sessions will end immediately.`)) return;
    setBusyAction({ id: target.id, action }); setMessage("");
    try {
      const response = await apiFetch(`/api/users/${encodeURIComponent(target.id)}`, {
        method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify({ action }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "The account status could not be updated.");
      if (body.user.accountStatus !== "active" && selectedUserId === target.id) onSelectUser(null);
      setMessage(`${target.username} is now ${body.user.accountStatus}.`);
      await onUsersChanged();
    } catch (error) { setMessage(error instanceof Error ? error.message : "The account status could not be updated."); }
    finally { setBusyAction(null); }
  }

  function requestDelete(target: UserSummary) {
    setDeleteTarget(target); setAdminPassword(""); setMessage("");
  }

  async function confirmDelete(event: FormEvent) {
    event.preventDefault();
    if (!deleteTarget) return;
    setBusyAction({ id: deleteTarget.id, action: "delete" }); setMessage("");
    try {
      const response = await apiFetch(`/api/users/${encodeURIComponent(deleteTarget.id)}`, {
        method: "DELETE", headers: { "content-type": "application/json" }, body: JSON.stringify({ password: adminPassword }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "The account could not be deleted.");
      const deletedUsername = deleteTarget.username;
      if (selectedUserId === deleteTarget.id) onSelectUser(null);
      setDeleteTarget(null); setAdminPassword(""); setMessage(`${deletedUsername} was permanently deleted.`);
      await onUsersChanged();
    } catch (error) { setMessage(error instanceof Error ? error.message : "The account could not be deleted."); }
    finally { setBusyAction(null); }
  }

  return <>
    <section className="panel user-directory">
      <div className="panel-title"><div><p className="eyebrow">USER DIRECTORY</p><h2>Account management</h2></div><span>{users.length} accounts</span></div>
      {message && <p className="user-action-message" role="status">{message}</p>}
      <div className="user-table">
        <div className="user-table-head"><span>User</span><span>Status</span><span>Scans</span><span>Safe</span><span>Risky</span><span>Last activity</span><span>Actions</span></div>
        {users.map((item) => {
          const pending = busyAction?.id === item.id;
          const displayStatus = item.role !== "admin" && !item.emailVerified && item.accountStatus === "active" ? "pending" : (item.accountStatus || "active");
          return <div className={selectedUserId === item.id ? "selected" : ""} key={item.id}>
            <span className="user-identity"><b>{item.username.slice(0, 1).toUpperCase()}</b><span><strong>{item.username}</strong><small>{item.email || item.role} · {item.emailVerified || item.role === "admin" ? "verified" : "pending verification"}</small></span></span>
            <span className={`account-status ${displayStatus}`}>{displayStatus === "pending" ? "pending verification" : displayStatus}</span>
            <span>{item.scanCount}</span><span>{item.safeCount}</span><span>{item.riskyCount}</span>
            <span>{item.lastActivityAt ? new Date(item.lastActivityAt).toLocaleString() : "No activity"}</span>
            <span className="user-actions">
              <button onClick={() => onSelectUser(item.id)}>Activity</button>
              {item.role === "admin" ? <small>Protected</small> : <>
                {item.emailVerified && item.accountStatus === "active" && <button className="deactivate" disabled={pending} onClick={() => void changeStatus(item, "deactivate")}>Deactivate</button>}
                {item.accountStatus === "deactivated" && <button className="activate" disabled={pending} onClick={() => void changeStatus(item, "activate")}>Activate</button>}
                {item.accountStatus !== "archived" && <button className="archive" disabled={pending} onClick={() => void changeStatus(item, "archive")}>Archive</button>}
                {item.accountStatus === "archived" && <button className="activate" disabled={pending} onClick={() => void changeStatus(item, "restore")}>Restore</button>}
                <button className="delete" disabled={pending} onClick={() => requestDelete(item)}>Delete</button>
              </>}
            </span>
          </div>;
        })}
      </div>
    </section>
    {deleteTarget && <div className="account-modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget && !busyAction) setDeleteTarget(null); }}>
      <form className="account-modal" role="dialog" aria-modal="true" aria-labelledby="delete-account-title" onSubmit={confirmDelete}>
        <p className="eyebrow">PERMANENT ACTION</p><h2 id="delete-account-title">Delete {deleteTarget.username}?</h2>
        <p>This permanently removes the account. Its historical scans and audit records remain anonymized for security reporting.</p>
        <label>Enter your administrator password<input type="password" autoComplete="current-password" required value={adminPassword} onChange={(event) => setAdminPassword(event.target.value)} placeholder="Administrator password" /></label>
        {message && <p className="form-message" role="alert">{message}</p>}
        <div><button type="button" className="secondary-action" disabled={Boolean(busyAction)} onClick={() => { setDeleteTarget(null); setAdminPassword(""); setMessage(""); }}>Cancel</button><button className="danger-action" disabled={Boolean(busyAction) || !adminPassword}>{busyAction ? "Deleting…" : "Permanently delete"}</button></div>
      </form>
    </div>}
  </>;
}

function AlertSettingsPanel() {
  const [alertEmail, setAlertEmail] = useState("");
  const [emailConfigured, setEmailConfigured] = useState(false);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(true);

  useEffect(() => {
    let active = true;
    void apiFetch("/api/admin/alert-settings").then(async (response) => {
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "Alert settings could not be loaded.");
      if (active) { setAlertEmail(body.alertEmail || ""); setEmailConfigured(Boolean(body.emailConfigured)); }
    }).catch((error) => { if (active) setMessage(error instanceof Error ? error.message : "Alert settings could not be loaded."); })
      .finally(() => { if (active) setBusy(false); });
    return () => { active = false; };
  }, []);

  async function save(event: FormEvent) {
    event.preventDefault(); setBusy(true); setMessage("");
    try {
      const response = await apiFetch("/api/admin/alert-settings", {
        method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify({ alertEmail }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "Alert settings could not be saved.");
      setAlertEmail(body.alertEmail || ""); setEmailConfigured(Boolean(body.emailConfigured));
      setMessage(!body.emailConfigured
        ? "Recipient saved, but the email provider is not configured on the server. Verification and threat-alert emails cannot be sent yet."
        : body.alertEmail ? "Threat alerts will be sent to this address." : "Threat-alert emails are disabled until an address is entered.");
    } catch (error) { setMessage(error instanceof Error ? error.message : "Alert settings could not be saved."); }
    finally { setBusy(false); }
  }

  return <section className="panel alert-settings-panel">
    <div className="panel-title"><div><p className="eyebrow">EMAIL REPORTING</p><h2>DICT / test alert recipient</h2></div><span>{emailConfigured ? "Provider ready" : "Provider missing"}</span></div>
    <p>Suspicious and malicious QR results are emailed here. Detected links enter the pending intelligence list and require administrator approval.</p>
    {!emailConfigured && <p className="form-message" role="alert">Email delivery is unavailable. Configure either Resend or Gmail SMTP credentials in the deployment before accepting registrations.</p>}
    <form onSubmit={save}><label>Recipient email<input type="email" maxLength={254} value={alertEmail} onChange={(event) => setAlertEmail(event.target.value)} placeholder="your-test-email@example.com" /></label><button className="primary-action" disabled={busy}>{busy ? "Saving…" : "Save recipient"}</button></form>
    {message && <p className="form-message" role="status">{message}</p>}
  </section>;
}

function ActivityList({ activity, showUser }: { activity: Activity[]; showUser: boolean }) {
  return <div className="audit-list">{activity.map((item) => <article key={item.id}><span className={`audit-icon ${item.action}`}>{item.action === "qr_scanned" ? "QR" : item.action === "signed_in" ? "IN" : item.action === "signed_out" ? "OUT" : item.action === "account_created" ? "+" : "IOC"}</span><div><strong>{showUser ? `${item.username} · ` : ""}{activityLabels[item.action] || item.action.replaceAll("_", " ")}</strong><small>{item.action === "qr_scanned" && item.detail.classification ? `${item.detail.classification} · risk ${item.detail.riskScore}/100 · ${item.detail.source}` : item.action.startsWith("indicator_") ? `${item.detail.indicatorType}: ${item.detail.indicator}` : item.role}</small></div><time dateTime={item.createdAt}>{new Date(item.createdAt).toLocaleString()}</time></article>)}{!activity.length && <p className="empty-activity">No activity recorded yet.</p>}</div>;
}

function StatusPill({ value }: { value: Classification }) { return <span className={`status-pill ${value.toLowerCase()}`}><i />{value}</span>; }
function Metric({ label, value, tone = "" }: { label: string; value: string | number; tone?: string }) { return <div className={`metric-card ${tone}`}><span>{label}</span><strong>{value}</strong></div>; }

function AuthLoading() {
  return <main className="auth-shell"><div className="auth-loading" role="status"><span className="brand-mark"><span>Q</span></span><strong>QRBased Sentinel</strong><small>Checking your session…</small></div></main>;
}

function PasswordField({ label, value, autoComplete, placeholder, onChange }: {
  label: string;
  value: string;
  autoComplete: "current-password" | "new-password";
  placeholder: string;
  onChange: (value: string) => void;
}) {
  const [visible, setVisible] = useState(false);

  return <label>{label}<span className="password-field"><input type={visible ? "text" : "password"} autoComplete={autoComplete} required minLength={8} maxLength={128} value={value} onChange={(event) => onChange(event.target.value)} placeholder={placeholder} /><button type="button" className="password-toggle" onClick={() => setVisible((current) => !current)} aria-label={`${visible ? "Hide" : "Show"} ${label.toLowerCase()}`} aria-pressed={visible}><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6Z" /><circle cx="12" cy="12" r="2.75" />{visible && <path d="m4 4 16 16" />}</svg></button></span></label>;
}

function AuthScreen({ mode, form, message, pendingVerificationEmail, busy, onModeChange, onFormChange, onSubmit, onResendVerification }: {
  mode: AuthMode;
  form: { username: string; email: string; password: string; confirmPassword: string };
  message: string;
  pendingVerificationEmail: string;
  busy: boolean;
  onModeChange: (mode: AuthMode) => void;
  onFormChange: (form: { username: string; email: string; password: string; confirmPassword: string }) => void;
  onSubmit: (event: FormEvent) => void;
  onResendVerification: () => void;
}) {
  const heading = mode === "login" ? "Sign in to continue" : mode === "register" ? "Set up your access" : mode === "forgot" ? "Reset your password" : "Choose a new password";
  const description = mode === "login" ? "Use your email or username and password." : mode === "register" ? "Create an account with your email address." : mode === "forgot" ? "Enter your account email and we’ll send you a secure reset link." : "Enter a new password for your account.";

  return <main className="auth-shell"><section className="auth-card">
    <div className="auth-intro">
      <div className="auth-brand"><span className="brand-mark"><span>Q</span></span><span><strong>QRBased</strong><small>Sentinel</small></span></div>
      <p className="eyebrow">PAYMENT QR SECURITY</p><h1>Scan with confidence.</h1>
      <p>Inspect QR payment payloads, review risk signals, and monitor scan activity from a protected workspace.</p>
      <div className="auth-features"><span>◆ Explainable risk scoring</span><span>◆ QR image and camera scanning</span><span>◆ Local threat-intelligence matching</span></div>
    </div>
    <form className="auth-form" onSubmit={onSubmit}>
      {mode !== "reset" && <div className="auth-tabs"><button type="button" className={mode === "login" ? "active" : ""} onClick={() => onModeChange("login")}>Sign in</button><button type="button" className={mode === "register" ? "active" : ""} onClick={() => onModeChange("register")}>Register</button></div>}
      <div><p className="eyebrow">{mode === "login" ? "WELCOME BACK" : mode === "register" ? "CREATE AN ACCOUNT" : "ACCOUNT RECOVERY"}</p><h2>{heading}</h2><p>{description}</p></div>
      {mode !== "reset" && <label>{mode === "login" ? "Email or username" : "Email address"}<input type={mode === "login" ? "text" : "email"} autoComplete={mode === "login" ? "username" : "email"} required maxLength={254} value={form.email} onChange={(event) => onFormChange({ ...form, email: event.target.value })} placeholder={mode === "login" ? "Email or username" : "you@example.com"} /></label>}
      {(mode === "login" || mode === "register" || mode === "reset") && <PasswordField key={`password-${mode}`} label={mode === "reset" ? "New password" : "Password"} autoComplete={mode === "login" ? "current-password" : "new-password"} value={form.password} onChange={(password) => onFormChange({ ...form, password })} placeholder={mode === "reset" ? "Enter new password" : "Enter password"} />}
      {(mode === "register" || mode === "reset") && <PasswordField label="Confirm password" autoComplete="new-password" value={form.confirmPassword} onChange={(confirmPassword) => onFormChange({ ...form, confirmPassword })} placeholder="Repeat password" />}
      {mode === "login" && <button type="button" className="forgot-password" onClick={() => onModeChange("forgot")}>Forgot password?</button>}
      <button className="analyze-button" disabled={busy}>{busy ? "Please wait…" : mode === "login" ? "Sign in" : mode === "register" ? "Create account" : mode === "forgot" ? "Send reset link" : "Update password"}<span>→</span></button>
      {message && <p className="form-message" role="alert">{message}</p>}
      {mode === "login" && pendingVerificationEmail && <button className="resend-verification" type="button" disabled={busy} onClick={onResendVerification}>Resend verification email</button>}
      {(mode === "forgot" || mode === "reset") && <button className="back-to-signin" type="button" disabled={busy} onClick={() => onModeChange("login")}>Back to sign in</button>}
    </form>
  </section></main>;
}
