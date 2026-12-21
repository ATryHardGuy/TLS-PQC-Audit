use std::sync::Arc;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Frame, Margin, RichText, ScrollArea, Stroke,
    TextStyle, Visuals,
};
use tokio::sync::Semaphore;

use tls_pqc_audit::catalog::Weakness;
use tls_pqc_audit::report::export::{self, ExportFormat};
use tls_pqc_audit::cli::parse_target;
use tls_pqc_audit::probe::{self, PqcPosture};
use tls_pqc_audit::report::ScanReport;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThemePreset {
    OledHud,
    AmberCluster,
    HighContrastLight,
    FalloutPipBoy,
}

struct Palette {
    panel_bg: Color32,
    extreme_bg: Color32,
    card_bg: Color32,
    card_elevated: Color32,
    border: Color32,
    text_fg: Color32,
    muted_fg: Color32,
    accent: Color32,
    ok: Color32,
    warn: Color32,
    bad: Color32,
}

impl ThemePreset {
    fn label(self) -> &'static str {
        match self {
            Self::OledHud => "OLED HUD",
            Self::AmberCluster => "Amber Cluster",
            Self::HighContrastLight => "High-Contrast Light",
            Self::FalloutPipBoy => "Fallout Pip-Boy",
        }
    }

    fn palette(self) -> Palette {
        match self {
            Self::OledHud => Palette {
                panel_bg: Color32::from_rgb(8, 12, 18),
                extreme_bg: Color32::from_rgb(4, 6, 10),
                card_bg: Color32::from_rgb(13, 20, 30),
                card_elevated: Color32::from_rgb(18, 28, 42),
                border: Color32::from_rgb(34, 52, 74),
                text_fg: Color32::from_rgb(224, 236, 248),
                muted_fg: Color32::from_rgb(125, 148, 174),
                accent: Color32::from_rgb(45, 212, 191),
                ok: Color32::from_rgb(52, 211, 153),
                warn: Color32::from_rgb(251, 191, 36),
                bad: Color32::from_rgb(248, 113, 113),
            },
            Self::AmberCluster => Palette {
                panel_bg: Color32::from_rgb(14, 9, 4),
                extreme_bg: Color32::from_rgb(7, 4, 2),
                card_bg: Color32::from_rgb(22, 14, 7),
                card_elevated: Color32::from_rgb(32, 20, 10),
                border: Color32::from_rgb(96, 52, 16),
                text_fg: Color32::from_rgb(255, 204, 136),
                muted_fg: Color32::from_rgb(174, 120, 68),
                accent: Color32::from_rgb(255, 138, 28),
                ok: Color32::from_rgb(134, 239, 172),
                warn: Color32::from_rgb(253, 224, 71),
                bad: Color32::from_rgb(251, 113, 133),
            },
            Self::HighContrastLight => Palette {
                panel_bg: Color32::from_rgb(244, 247, 250),
                extreme_bg: Color32::from_rgb(255, 255, 255),
                card_bg: Color32::from_rgb(255, 255, 255),
                card_elevated: Color32::from_rgb(235, 240, 246),
                border: Color32::from_rgb(185, 198, 214),
                text_fg: Color32::from_rgb(15, 23, 42),
                muted_fg: Color32::from_rgb(71, 85, 105),
                accent: Color32::from_rgb(3, 105, 161),
                ok: Color32::from_rgb(21, 128, 61),
                warn: Color32::from_rgb(161, 98, 7),
                bad: Color32::from_rgb(185, 28, 28),
            },
            Self::FalloutPipBoy => Palette {
                panel_bg: Color32::from_rgb(10, 20, 11),
                extreme_bg: Color32::from_rgb(5, 11, 6),
                card_bg: Color32::from_rgb(16, 32, 18),
                card_elevated: Color32::from_rgb(23, 46, 26),
                border: Color32::from_rgb(45, 106, 52),
                text_fg: Color32::from_rgb(200, 255, 200),
                muted_fg: Color32::from_rgb(111, 158, 116),
                accent: Color32::from_rgb(57, 255, 102),
                ok: Color32::from_rgb(74, 255, 138),
                warn: Color32::from_rgb(212, 255, 102),
                bad: Color32::from_rgb(255, 92, 92),
            },
        }
    }

    fn apply(self, ctx: &egui::Context) {
        let p = self.palette();
        let mut visuals = match self {
            Self::HighContrastLight => Visuals::light(),
            _ => Visuals::dark(),
        };

        visuals.panel_fill = p.panel_bg;
        visuals.extreme_bg_color = p.extreme_bg;
        visuals.override_text_color = Some(p.text_fg);
        visuals.selection.bg_fill = p.accent.linear_multiply(0.32);
        visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);
        visuals.widgets.noninteractive.bg_fill = p.card_bg;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
        visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);
        visuals.widgets.inactive.bg_fill = p.extreme_bg;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
        visuals.widgets.inactive.corner_radius = CornerRadius::same(6);
        visuals.widgets.hovered.bg_fill = p.accent.linear_multiply(0.16);
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.accent);
        visuals.widgets.active.bg_fill = p.accent.linear_multiply(0.28);
        visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, p.accent);

        let mut style = (*ctx.style()).clone();
        style.text_styles.insert(
            TextStyle::Heading,
            FontId::new(16.0, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Body,
            FontId::new(13.0, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Button,
            FontId::new(12.5, FontFamily::Monospace),
        );
        style.text_styles.insert(
            TextStyle::Small,
            FontId::new(11.0, FontFamily::Monospace),
        );
        style.visuals = visuals;
        ctx.set_style(style);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InspectorTab {
    Overview,
    Ciphers,
    CertChain,
    Compare,
    RawJson,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetRunState {
    Idle,
    Running,
    Done,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortMetric {
    Grade,
    Rtt,
    Expiry,
}

#[derive(Debug, Clone)]
struct TargetSlot {
    generation: u64,
    state: TargetRunState,
    cancel_flag: Option<Arc<AtomicBool>>,
}

#[derive(Default)]
struct FleetRunnerState {
    slots: HashMap<String, TargetSlot>,
}

impl FleetRunnerState {
    fn start(&mut self, key: &str) -> (u64, Arc<AtomicBool>) {
        let slot = self.slots.entry(key.to_string()).or_insert(TargetSlot {
            generation: 0,
            state: TargetRunState::Idle,
            cancel_flag: None,
        });
        if let Some(prev) = slot.cancel_flag.take() {
            prev.store(true, Ordering::Relaxed);
        }
        slot.generation += 1;
        let flag = Arc::new(AtomicBool::new(false));
        slot.cancel_flag = Some(Arc::clone(&flag));
        slot.state = TargetRunState::Running;
        (slot.generation, flag)
    }

    fn cancel(&mut self, key: &str) {
        if let Some(slot) = self.slots.get_mut(key) {
            if let Some(flag) = slot.cancel_flag.take() {
                flag.store(true, Ordering::Relaxed);
            }
            if slot.state == TargetRunState::Running {
                slot.state = TargetRunState::Cancelled;
            }
        }
    }

    fn accept(&mut self, key: &str, generation: u64) -> bool {
        let Some(slot) = self.slots.get_mut(key) else {
            return false;
        };
        let cancelled = slot
            .cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed));
        if cancelled || slot.generation != generation {
            return false;
        }
        slot.cancel_flag = None;
        slot.state = TargetRunState::Done;
        true
    }

    fn state_of(&self, key: &str) -> TargetRunState {
        self.slots
            .get(key)
            .map(|s| s.state)
            .unwrap_or(TargetRunState::Idle)
    }
}

fn target_key(host: &str, port: u16) -> String {
    format!("{host}:{port}")
}

fn pqc_rank(posture: PqcPosture) -> u8 {
    match posture {
        PqcPosture::HybridPqcCapableHandshake => 0,
        PqcPosture::ClassicOnly => 1,
        PqcPosture::Unconfirmed => 2,
    }
}

fn grade_rank(grade: &str) -> u8 {
    match grade {
        "A+" => 0,
        "A" => 1,
        "B" => 2,
        "C" => 3,
        "D" => 4,
        _ => 5,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanPhase {
    Idle,
    Handshake,
    LegacySweep,
    CertAudit,
    Complete,
}

impl ScanPhase {
    fn label(self) -> &'static str {
        match self {
            Self::Idle => "IDLE",
            Self::Handshake => "TLS 1.3 / PQC",
            Self::LegacySweep => "LEGACY SWEEP",
            Self::CertAudit => "X.509 AUDIT",
            Self::Complete => "COMPLETE",
        }
    }
}

enum ScanEvent {
    Phase(String, u64, ScanPhase),
    Report(String, u64, ScanReport),
    Done,
}

struct ScannerGui {
    targets_input: String,
    default_port: u16,
    timeout_secs: u64,
    concurrency: usize,
    theme: ThemePreset,
    theme_dirty: bool,
    active_tab: InspectorTab,
    json_filter: String,
    scanning: bool,
    active_target: String,
    phase: ScanPhase,
    completed_count: usize,
    total_count: usize,
    reports: Vec<ScanReport>,
    selected_key: Option<String>,
    baseline_key: Option<String>,
    compare_selected: bool,
    compare_left_key: Option<String>,
    compare_right_key: Option<String>,
    runner: FleetRunnerState,
    grade_filters: BTreeSet<String>,
    pqc_filters: BTreeSet<u8>,
    sort_by: SortMetric,
    status_note: String,
    rx: Option<Receiver<ScanEvent>>,
    active_tx: Option<std::sync::mpsc::Sender<ScanEvent>>,
}

impl Default for ScannerGui {
    fn default() -> Self {
        Self {
            targets_input: "cloudflare.com, example.com".to_string(),
            default_port: 443,
            timeout_secs: 5,
            concurrency: 4,
            theme: ThemePreset::AmberCluster,
            theme_dirty: true,
            active_tab: InspectorTab::Overview,
            json_filter: String::new(),
            scanning: false,
            active_target: "-".to_string(),
            phase: ScanPhase::Idle,
            completed_count: 0,
            total_count: 0,
            reports: Vec::new(),
            selected_key: None,
            baseline_key: None,
            runner: FleetRunnerState::default(),
            grade_filters: BTreeSet::new(),
            pqc_filters: BTreeSet::new(),
            sort_by: SortMetric::Grade,
            status_note: "Ready".to_string(),
            rx: None,
            active_tx: None,
            compare_selected: false,
            compare_left_key: None,
            compare_right_key: None,
        }
    }
}


impl ScannerGui {
    fn upsert_report(&mut self, report: ScanReport) {
        let key = target_key(&report.host, report.port);
        if let Some(existing) = self
            .reports
            .iter_mut()
            .find(|r| target_key(&r.host, r.port) == key)
        {
            *existing = report;
        } else {
            self.reports.push(report);
        }
        if self.selected_key.is_none() {
            self.selected_key = Some(key);
        }
    }

    fn visible_indices(&self) -> Vec<usize> {
        let mut idxs: Vec<usize> = self
            .reports
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                let g_ok = self.grade_filters.is_empty()
                    || self.grade_filters.contains(&r.grade_report.grade);
                let p_ok = self.pqc_filters.is_empty()
                    || self.pqc_filters.contains(&pqc_rank(r.modern.pqc_posture));
                g_ok && p_ok
            })
            .map(|(i, _)| i)
            .collect();

        idxs.sort_by(|&a, &b| {
            let ra = &self.reports[a];
            let rb = &self.reports[b];
            match self.sort_by {
                SortMetric::Grade => grade_rank(&ra.grade_report.grade)
                    .cmp(&grade_rank(&rb.grade_report.grade))
                    .then_with(|| rb.grade_report.score.cmp(&ra.grade_report.score))
                    .then_with(|| ra.host.cmp(&rb.host)),
                SortMetric::Rtt => {
                    let la = u64::MAX;
                    let lb = u64::MAX;
                    la.cmp(&lb).then_with(|| ra.host.cmp(&rb.host))
                }
                SortMetric::Expiry => {
                    let ea = ra.cert_audit.certificates.first().map(|c| c.days_until_expiry).unwrap_or(i64::MAX);
                    let eb = rb.cert_audit.certificates.first().map(|c| c.days_until_expiry).unwrap_or(i64::MAX);
                    ea.cmp(&eb).then_with(|| ra.host.cmp(&rb.host))
                }
            }
        });
        idxs
    }

    fn rescan_target(&mut self, host: String, port: u16) {
        let key = target_key(&host, port);
        let (generation, cancel_flag) = self.runner.start(&key);
        self.selected_key = Some(key.clone());
        self.scanning = true;
        self.status_note = format!("Re-scanning {key} (gen {generation})");

        let tx = if let Some(existing_tx) = self.active_tx.clone() {
            existing_tx
        } else {
            let (new_tx, rx) = mpsc::channel();
            self.rx = Some(rx);
            self.active_tx = Some(new_tx.clone());
            new_tx
        };
        let timeout_dur = Duration::from_secs(self.timeout_secs.max(1));

        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            rt.block_on(async move {
                if cancel_flag.load(Ordering::Relaxed) {
                    return;
                }
                let _ = tx.send(ScanEvent::Phase(key.clone(), generation, ScanPhase::Handshake));
                let modern = probe::probe_modern(&host, port, timeout_dur).await;
                if cancel_flag.load(Ordering::Relaxed) {
                    return;
                }
                let _ = tx.send(ScanEvent::Phase(key.clone(), generation, ScanPhase::LegacySweep));
                let legacy = probe::probe_legacy(&host, port, timeout_dur).await;
                if cancel_flag.load(Ordering::Relaxed) {
                    return;
                }
                let _ = tx.send(ScanEvent::Phase(key.clone(), generation, ScanPhase::CertAudit));
                let cert_audit = probe::audit_cert_chain(&host, &modern.cert_chain_der);
                let dns = probe::dns::resolve_target(&host, port, timeout_dur).await.ok();
                let transport_audit = Some(
                    tls_pqc_audit::transport_audit::TransportAudit::from_probe_results(
                        &modern,
                        Some(&legacy),
                        None,
                        None,
                    ),
                );
                let grade_report = tls_pqc_audit::report::grade::evaluate_grade_with_transport(
                    &modern,
                    &legacy,
                    &cert_audit,
                    transport_audit.as_ref(),
                );
                let report = ScanReport {
                    host,
                    port,
                    modern,
                    legacy,
                    cert_audit,
                    grade_report,
                    dns,
                    transport_audit,
                };
                if !cancel_flag.load(Ordering::Relaxed) {
                    let _ = tx.send(ScanEvent::Report(key, generation, report));
                }
            });
        });
    }
}

fn card_frame(bg: Color32, border: Color32) -> Frame {
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
}

fn badge_pill(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, fg.linear_multiply(0.55)))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).font(FontId::monospace(11.0)).strong().color(fg));
        });
}

fn pqc_badge_text(posture: PqcPosture) -> &'static str {
    match posture {
        PqcPosture::HybridPqcCapableHandshake => "ML-KEM (EST)",
        PqcPosture::ClassicOnly => "CLASSIC",
        PqcPosture::Unconfirmed => "UNCONF",
    }
}

fn grade_color(grade: &str, p: &Palette) -> Color32 {
    match grade {
        "A+" | "A" => p.ok,
        "B" => p.accent,
        "C" => p.warn,
        _ => p.bad,
    }
}

impl ScannerGui {
    fn start_scan(&mut self) {
        let raw_targets: Vec<String> = self
            .targets_input
            .split([',', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();

        if raw_targets.is_empty() {
            self.status_note = "Enter at least one host or host:port target.".to_string();
            return;
        }

        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        self.active_tx = Some(tx.clone());
        self.reports.clear();
        self.selected_key = None;
        self.completed_count = 0;
        self.total_count = raw_targets.len();
        self.scanning = true;
        self.phase = ScanPhase::Handshake;
        self.status_note = format!("Scanning {} target(s)", self.total_count);

        let parsed_targets: Vec<(String, u16, u64, Arc<AtomicBool>)> = raw_targets
            .into_iter()
            .map(|raw| {
                let target = parse_target(&raw, self.default_port);
                let key = target_key(&target.host, target.port);
                let (generation, cancel_flag) = self.runner.start(&key);
                (target.host, target.port, generation, cancel_flag)
            })
            .collect();

        let timeout_dur = Duration::from_secs(self.timeout_secs.max(1));
        let permits = self.concurrency.max(1);

        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");

            rt.block_on(async move {
                let sem = Arc::new(Semaphore::new(permits));
                let mut join_set = tokio::task::JoinSet::new();

                for (host, port, generation, cancel_flag) in parsed_targets {
                    let key = target_key(&host, port);
                    let sem = Arc::clone(&sem);
                    let tx = tx.clone();
                    join_set.spawn(async move {
                        let _permit = sem.acquire().await.expect("semaphore closed");
                        if cancel_flag.load(Ordering::Relaxed) {
                            return None;
                        }
                        let _ = tx.send(ScanEvent::Phase(key.clone(), generation, ScanPhase::Handshake));
                        let modern = probe::probe_modern(&host, port, timeout_dur).await;
                        if cancel_flag.load(Ordering::Relaxed) {
                            return None;
                        }

                        let _ = tx.send(ScanEvent::Phase(key.clone(), generation, ScanPhase::LegacySweep));
                        let legacy = probe::probe_legacy(&host, port, timeout_dur).await;
                        if cancel_flag.load(Ordering::Relaxed) {
                            return None;
                        }

                        let _ = tx.send(ScanEvent::Phase(key.clone(), generation, ScanPhase::CertAudit));
                        let cert_audit = probe::audit_cert_chain(&host, &modern.cert_chain_der);
                        let dns = probe::dns::resolve_target(&host, port, timeout_dur).await.ok();
                        let transport_audit = Some(tls_pqc_audit::transport_audit::TransportAudit::from_probe_results(
                            &modern,
                            Some(&legacy),
                            None,
                            None,
                        ));
                        let grade_report = tls_pqc_audit::report::grade::evaluate_grade_with_transport(
                            &modern,
                            &legacy,
                            &cert_audit,
                            transport_audit.as_ref(),
                        );
                        if cancel_flag.load(Ordering::Relaxed) {
                            return None;
                        }
                        Some((
                            key,
                            generation,
                            ScanReport {
                                host,
                                port,
                                modern,
                                legacy,
                                cert_audit,
                                grade_report,
                                dns,
                                transport_audit,
                            },
                        ))
                    });
                }

                while let Some(res) = join_set.join_next().await {
                    if let Ok(Some((key, generation, report))) = res {
                        let _ = tx.send(ScanEvent::Report(key, generation, report));
                    }
                }
                let _ = tx.send(ScanEvent::Done);
            });
        });
    }

    fn drain_events(&mut self) {
        if let Some(rx) = self.rx.take() {
            let mut events = Vec::new();
            let mut finished = false;
            while let Ok(ev) = rx.try_recv() {
                if matches!(ev, ScanEvent::Done) {
                    finished = true;
                    break;
                }
                events.push(ev);
            }
            for ev in events {
                match ev {
                    ScanEvent::Phase(target, _gen, phase) => {
                        self.active_target = target;
                        self.phase = phase;
                    }
                    ScanEvent::Report(key, generation, report) => {
                        if self.runner.accept(&key, generation) {
                            self.completed_count += 1;
                            self.upsert_report(report);
                        }
                    }
                    ScanEvent::Done => {}
                }
            }
            if finished {
                self.scanning = false;
                self.phase = ScanPhase::Complete;
                self.status_note = format!(
                    "Done {}/{}",
                    self.completed_count, self.total_count
                );
            } else {
                self.rx = Some(rx);
            }
        }
    }

}

impl eframe::App for ScannerGui {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.theme_dirty {
            self.theme.apply(ctx);
            self.theme_dirty = false;
        }

        self.drain_events();
        if self.scanning {
            ctx.request_repaint_after(Duration::from_millis(100));
        }

        let p = self.theme.palette();

        // Top Telemetry Strip
        egui::TopBottomPanel::top("telemetry_strip")
            .frame(
                Frame::new()
                    .fill(p.extreme_bg)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(Margin::symmetric(14, 8)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("TLS-PQC-AUDIT")
                            .font(FontId::monospace(14.0))
                            .strong()
                            .color(p.accent),
                    );
                    ui.separator();
                    for preset in [
                        ThemePreset::OledHud,
                        ThemePreset::AmberCluster,
                        ThemePreset::HighContrastLight,
                        ThemePreset::FalloutPipBoy,
                    ] {
                        if ui.selectable_label(self.theme == preset, preset.label()).clicked() {
                            self.theme = preset;
                            self.theme_dirty = true;
                        }
                    }
                    ui.separator();
                    badge_pill(
                        ui,
                        &format!("STAGE: {}", self.phase.label()),
                        if self.scanning { p.warn } else { p.accent },
                        p.card_bg,
                    );
                    if self.scanning {
                        ui.label(
                            RichText::new(&self.active_target)
                                .font(FontId::monospace(12.0))
                                .color(p.muted_fg),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let budget = format!("BUDGET {}s", self.timeout_secs);
                        ui.label(
                            RichText::new(budget)
                                .font(FontId::monospace(12.0))
                                .color(p.muted_fg),
                        );
                        ui.separator();
                        ui.label(
                            RichText::new(&self.status_note)
                                .font(FontId::monospace(12.0))
                                .color(p.text_fg),
                        );
                    });
                });
            });

        // Bottom Dock (Wrapped Controls)
        egui::TopBottomPanel::bottom("bottom_dock")
            .frame(
                Frame::new()
                    .fill(p.panel_bg)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(Margin::symmetric(14, 10)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("TARGETS").font(FontId::monospace(11.0)).color(p.muted_fg));
                    ui.add(
                        egui::TextEdit::multiline(&mut self.targets_input)
                            .desired_rows(2)
                            .desired_width(ui.available_width())
                            .font(FontId::monospace(12.5)),
                    );
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("PORT").font(FontId::monospace(11.0)).color(p.muted_fg));
                    ui.add(egui::DragValue::new(&mut self.default_port).range(1..=65535));
                    ui.separator();
                    ui.label(RichText::new("TIMEOUT").font(FontId::monospace(11.0)).color(p.muted_fg));
                    ui.add(egui::DragValue::new(&mut self.timeout_secs).range(1..=60).suffix("s"));
                    ui.separator();
                    ui.label(RichText::new("WORKERS").font(FontId::monospace(11.0)).color(p.muted_fg));
                    ui.add(egui::DragValue::new(&mut self.concurrency).range(1..=32));

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let scan_label = if self.scanning { "SCANNING..." } else { "RUN SCAN" };
                        if ui.add_enabled(!self.scanning, egui::Button::new(scan_label)).clicked() {
                            self.start_scan();
                        }
                        if !self.reports.is_empty() {
                            for (fmt, label) in [
                                (ExportFormat::Json, "SAVE JSON"),
                                (ExportFormat::Csv, "SAVE CSV"),
                                (ExportFormat::Markdown, "SAVE MD"),
                            ] {
                                if ui.button(label).clicked() {
                                    match export::save_with_dialog(fmt, &self.reports) {
                                        Ok(Some(path)) => {
                                            self.status_note =
                                                format!("Saved {}: {}", fmt.label(), path.display());
                                        }
                                        Ok(None) => {
                                            self.status_note =
                                                format!("{} export cancelled", fmt.label());
                                        }
                                        Err(e) => {
                                            self.status_note =
                                                format!("{} save failed: {e}", fmt.label());
                                        }
                                    }
                                }
                            }
                            if ui.button("COPY JSON").clicked() {
                                if let Ok(json) = serde_json::to_string_pretty(&self.reports) {
                                    ctx.copy_text(json);
                                    self.status_note = "Copied JSON to clipboard".to_string();
                                }
                            }
                        }
                    });
                });
            });

        // Left Target Queue Rail
        egui::SidePanel::left("target_rail")
            .resizable(true)
            .default_width(290.0)
            .frame(
                Frame::new()
                    .fill(p.panel_bg)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(Margin::same(10)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.heading("TARGET QUEUE");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("{}/{}", self.completed_count, self.total_count))
                                .font(FontId::monospace(12.0))
                                .color(p.muted_fg),
                        );
                    });
                });
                ui.add_space(6.0);
                let mut pending_rescan: Option<(String, u16)> = None;
                ScrollArea::vertical().show(ui, |ui| {
                    let visible = self.visible_indices();
                    for idx in visible {
                        let r = &self.reports[idx];
                        let key = target_key(&r.host, r.port);
                        let selected = self.selected_key.as_deref() == Some(key.as_str());
                        let run_state = self.runner.state_of(&key);
                        let bg = if selected { p.card_elevated } else { p.card_bg };
                        let border = if selected { p.accent } else { p.border };
                        let g_col = grade_color(&r.grade_report.grade, &p);

                        let resp = card_frame(bg, border).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("{}:{}", r.host, r.port))
                                        .font(FontId::monospace(13.0))
                                        .strong(),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    badge_pill(
                                        ui,
                                        &format!("{} {}", r.grade_report.grade, r.grade_report.score),
                                        g_col,
                                        g_col.linear_multiply(0.14),
                                    );
                                });
                            });
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                badge_pill(
                                    ui,
                                    pqc_badge_text(r.modern.pqc_posture),
                                    p.accent,
                                    p.extreme_bg,
                                );
                                let proto = r.modern.protocol.as_deref().unwrap_or("NONE");
                                let weak_n = r.legacy.accepted_weak_ciphers.len();
                                ui.label(
                                    RichText::new(format!("{proto} · weak={weak_n}"))
                                        .font(FontId::monospace(11.0))
                                        .color(p.muted_fg),
                                );
                            });
                        });
                        ui.horizontal(|ui| {
                            if ui.small_button("Re-scan").clicked() {
                                pending_rescan = Some((r.host.clone(), r.port));
                            }
                            if run_state == TargetRunState::Running && ui.small_button("Cancel").clicked() {
                                self.runner.cancel(&key);
                                self.status_note = format!("Cancelled {key}");
                            }
                            ui.label(
                                RichText::new(format!("{run_state:?}"))
                                    .font(FontId::monospace(10.0))
                                    .color(p.muted_fg),
                            );
                        });
                        if resp.response.interact(egui::Sense::click()).clicked() {
                            self.selected_key = Some(key);
                        }
                        ui.add_space(6.0);
                    }
                });
                if let Some((host, port)) = pending_rescan {
                    self.rescan_target(host, port);
                }
            });

        // Main Inspector Pane
        egui::CentralPanel::default()
            .frame(Frame::new().fill(p.panel_bg).inner_margin(Margin::same(14)))
            .show(ctx, |ui| {
                                // Filter, Sort & Fleet Telemetry Strip
                card_frame(p.card_bg, p.border).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("GRADE").font(FontId::monospace(11.0)).color(p.muted_fg));
                        for g in ["A+", "A", "B", "C", "D", "F"] {
                            let active = self.grade_filters.contains(g);
                            if ui.selectable_label(active, g).clicked() {
                                if active {
                                    self.grade_filters.remove(g);
                                } else {
                                    self.grade_filters.insert(g.to_string());
                                }
                            }
                        }
                        ui.separator();
                        ui.label(RichText::new("PQC").font(FontId::monospace(11.0)).color(p.muted_fg));
                        for (label, posture) in [
                            ("ML-KEM", PqcPosture::HybridPqcCapableHandshake),
                            ("CLASSIC", PqcPosture::ClassicOnly),
                            ("UNCONF", PqcPosture::Unconfirmed),
                        ] {
                            let rank = pqc_rank(posture);
                                let active = self.pqc_filters.contains(&rank);
                            if ui.selectable_label(active, label).clicked() {
                                if active {
                                    self.pqc_filters.remove(&rank);
                                } else {
                                    self.pqc_filters.insert(rank);
                                }
                            }
                        }
                        ui.separator();
                        ui.label(RichText::new("SORT").font(FontId::monospace(11.0)).color(p.muted_fg));
                        egui::ComboBox::from_id_salt("sort_metric")
                            .selected_text(match self.sort_by {
                                SortMetric::Grade => "Grade",
                                SortMetric::Rtt => "RTT",
                                SortMetric::Expiry => "Expiry",
                            })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.sort_by, SortMetric::Grade, "Grade");
                                ui.selectable_value(&mut self.sort_by, SortMetric::Rtt, "RTT");
                                ui.selectable_value(&mut self.sort_by, SortMetric::Expiry, "Expiry");
                            });
                    });

                    // Fleet-wide distributions (explicit total denominator)
                    let mut grade_counts: BTreeMap<&str, usize> = BTreeMap::new();
                    let mut pqc_counts: BTreeMap<&str, usize> = BTreeMap::new();
                    let tcp_sum = 0u64;
                    let tls_sum = 0u64;
                    for r in &self.reports {
                        *grade_counts.entry(r.grade_report.grade.as_str()).or_default() += 1;
                        *pqc_counts.entry(pqc_badge_text(r.modern.pqc_posture)).or_default() += 1;
                        let _ = &r.transport_audit;
                    }
                    let total_reports = self.reports.len();
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "Fleet ({total_reports} total): grades {:?} | pqc {:?}",
                            grade_counts, pqc_counts
                        ))
                        .font(FontId::monospace(11.0))
                        .color(p.muted_fg),
                    );
                    let denom = (tcp_sum + tls_sum).max(1) as f32;
                    let (bar_rect, _) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 10.0),
                        egui::Sense::hover(),
                    );
                    ui.painter().rect_filled(bar_rect, 4.0, p.extreme_bg);
                    let tcp_w = bar_rect.width() * (tcp_sum as f32 / denom);
                    let tls_w = bar_rect.width() * (tls_sum as f32 / denom);
                    let tcp_rect = egui::Rect::from_min_size(bar_rect.min, egui::vec2(tcp_w, bar_rect.height()));
                    let tls_rect = egui::Rect::from_min_size(
                        egui::pos2(bar_rect.min.x + tcp_w, bar_rect.min.y),
                        egui::vec2(tls_w, bar_rect.height()),
                    );
                    ui.painter().rect_filled(tcp_rect, 4.0, p.accent);
                    ui.painter().rect_filled(tls_rect, 4.0, p.ok);
                });
                ui.add_space(8.0);

                let Some(report) = self
                    .selected_key
                    .as_ref()
                    .and_then(|k| self.reports.iter().find(|r| target_key(&r.host, r.port) == *k))
                else {
                    card_frame(p.card_bg, p.border).show(ui, |ui| {
                        ui.heading("No Target Selected");
                        ui.label(
                            RichText::new("Add domains or host:port pairs in the dock below and click RUN SCAN.")
                                .color(p.muted_fg),
                        );
                    });
                    return;
                };

                // Handshake & Posture Hero (3-Column Summary Card)
                let g_col = grade_color(&report.grade_report.grade, &p);
                ui.columns(3, |cols| {
                    card_frame(p.card_bg, p.border).show(&mut cols[0], |ui| {
                        ui.label(RichText::new("GRADE & SCORE").font(FontId::monospace(11.0)).color(p.muted_fg));
                        ui.label(
                            RichText::new(format!("{}  {}/100", report.grade_report.grade, report.grade_report.score))
                                .font(FontId::monospace(22.0))
                                .strong()
                                .color(g_col),
                        );
                        let cap_note = if report.legacy.tls10_supported
                            || report.legacy.tls11_supported
                            || !report.legacy.accepted_weak_ciphers.is_empty()
                            || report.cert_audit.has_expired_cert
                        {
                            "Capped by legacy/cert policy"
                        } else {
                            "Uncapped posture"
                        };
                        ui.label(RichText::new(cap_note).font(FontId::monospace(11.0)).color(p.muted_fg));
                    });

                    card_frame(p.card_bg, p.border).show(&mut cols[1], |ui| {
                        ui.label(RichText::new("PROTOCOL & PQC").font(FontId::monospace(11.0)).color(p.muted_fg));
                        ui.label(
                            RichText::new(report.modern.protocol.as_deref().unwrap_or("NONE"))
                                .font(FontId::monospace(16.0))
                                .strong()
                                .color(p.accent),
                        );
                        ui.label(RichText::new(&report.grade_report.pqc_label).font(FontId::monospace(11.0)));
                        ui.label(
                            RichText::new("Provider estimate (no wire KeyShare proof)")
                                .font(FontId::monospace(10.5))
                                .color(p.muted_fg),
                        );
                    });

                    card_frame(p.card_bg, p.border).show(&mut cols[2], |ui| {
                        ui.label(RichText::new("RTT BREAKDOWN").font(FontId::monospace(11.0)).color(p.muted_fg));
                        let total_ms = report
                            .modern
                            .handshake_ms
                            .map(|v| format!("{v}ms"))
                            .unwrap_or_else(|| "-".to_string());
                        ui.label(
                            RichText::new(total_ms)
                                .font(FontId::monospace(22.0))
                                .strong(),
                        );
                        let tcp_s = report
                            .modern
                            .tcp_connect_ms
                            .map(|v| format!("{v}ms"))
                            .unwrap_or_else(|| "-".to_string());
                        let tls_s = report
                            .modern
                            .tls_handshake_ms
                            .map(|v| format!("{v}ms"))
                            .unwrap_or_else(|| "-".to_string());
                        let dns_s = report.dns.as_ref().map(|d| format!("DNS {}ms · v4:{} v6:{}", d.lookup_ms, d.ipv4_addrs.len(), d.ipv6_addrs.len())).unwrap_or_else(|| "DNS -".to_string());
                        let ta_s = report.transport_audit.as_ref().map(|t| format!("PQC {:?} · ALPN {:?} · h3:{} · CBC:{}", t.pqc_wire_status, t.alpn, t.h3_advertised.map(|b| if b { "yes" } else { "no" }).unwrap_or("n/a"), t.cipher_families.cbc_count)).unwrap_or_else(|| "Transport -".to_string());
                        ui.label(
                            RichText::new(format!("TCP {tcp_s}  |  TLS {tls_s}  |  {dns_s}  |  {ta_s}"))
                                .font(FontId::monospace(11.0))
                                .color(p.muted_fg),
                        );
                    });
                });

                ui.add_space(10.0);

                // Tab Bar
                ui.horizontal(|ui| {
                    for (tab, label) in [
                        (InspectorTab::Overview, "Overview & Remediations"),
                        (InspectorTab::Ciphers, "Cipher Matrix"),
                        (InspectorTab::CertChain, "Cert Chain"),
                        (InspectorTab::Compare, "Compare"),
                        (InspectorTab::RawJson, "Raw JSON"),
                    ] {
                        if ui.selectable_label(self.active_tab == tab, label).clicked() {
                            self.active_tab = tab;
                        }
                    }
                });
                ui.add_space(8.0);

                ScrollArea::vertical().show(ui, |ui| match self.active_tab {
                    InspectorTab::Overview => {
                        card_frame(p.card_bg, p.border).show(ui, |ui| {
                            ui.heading("Findings");
                            if report.grade_report.findings.is_empty() {
                                ui.label(RichText::new("No policy violations detected.").color(p.ok));
                            } else {
                                for f in &report.grade_report.findings {
                                    ui.label(RichText::new(format!("• {f}")).color(p.warn));
                                }
                            }
                            ui.add_space(10.0);
                            ui.heading("Remediations");
                            if report.grade_report.remediations.is_empty() {
                                ui.label(RichText::new("No remediation actions required.").color(p.muted_fg));
                            } else {
                                for r in &report.grade_report.remediations {
                                    ui.label(format!("• {r}"));
                                }
                            }
                        });
                    }
                    InspectorTab::Ciphers => {
                        card_frame(p.card_bg, p.border).show(ui, |ui| {
                            ui.heading("Modern Negotiated Suite");
                            ui.label(
                                RichText::new(format!(
                                    "{}  [AEAD / FS via {}]",
                                    report.modern.cipher_suite.as_deref().unwrap_or("none"),
                                    report.modern.protocol.as_deref().unwrap_or("none")
                                ))
                                .font(FontId::monospace(12.5))
                                .color(p.ok),
                            );
                        });
                        ui.add_space(8.0);
                        card_frame(p.card_bg, p.border).show(ui, |ui| {
                            ui.heading("Legacy / Weak Cipher Sweep");
                            if report.legacy.accepted_weak_ciphers.is_empty() {
                                ui.label(RichText::new("No weak or non-FS ciphers accepted.").color(p.ok));
                            } else {
                                for c in &report.legacy.accepted_weak_ciphers {
                                    let (flag, col) = match c.weakness {
                                        Some(Weakness::NullOrExport) => ("NULL/EXPORT · NO-FS", p.bad),
                                        Some(Weakness::Rc4) => ("RC4 · STREAM · NO-FS", p.bad),
                                        Some(Weakness::TripleDes) => ("3DES · CBC · NO-FS", p.bad),
                                        Some(Weakness::CbcMode) => ("CBC · LEGACY", p.warn),
                                        Some(Weakness::NoForwardSecrecy) => ("NO-FS", p.warn),
                                        None => ("UNKNOWN", p.muted_fg),
                                    };
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(format!("0x{:04X}", c.code))
                                                .font(FontId::monospace(12.5))
                                                .color(p.accent),
                                        );
                                        ui.label(RichText::new(&c.name).font(FontId::monospace(12.0)));
                                        badge_pill(ui, flag, col, col.linear_multiply(0.14));
                                    });
                                }
                            }
                        });
                    }
                    InspectorTab::CertChain => {
                        let warnings = tls_pqc_audit::cert_helpers::chain_order_warnings_for_entries(
                            &report.cert_audit.certificates,
                        );
                        for w in &warnings {
                            ui.label(RichText::new(format!("CHAIN WARNING: {w}")).color(p.warn));
                        }
                        for (i, cert) in report.cert_audit.certificates.iter().enumerate() {
                            card_frame(p.card_elevated, p.border).show(ui, |ui| {
                                let expiry_color = if cert.is_expired {
                                    p.bad
                                } else if cert.days_until_expiry <= 30 {
                                    p.warn
                                } else {
                                    p.ok
                                };
                                card_frame(p.card_bg, expiry_color).show(ui, |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "{} -> {}",
                                                cert.not_before, cert.not_after
                                            ))
                                            .font(FontId::monospace(14.0))
                                            .strong()
                                            .color(p.accent),
                                        );
                                        ui.label(
                                            RichText::new(format!(
                                                "({} days left  |  expired={})",
                                                cert.days_until_expiry, cert.is_expired
                                            ))
                                            .font(FontId::monospace(13.0))
                                            .strong()
                                            .color(expiry_color),
                                        );
                                    });
                                    ui.add_space(2.0);
                                    ui.label(
                                        RichText::new(format!("[{i}] Subject: {}", cert.subject))
                                            .font(FontId::monospace(11.5)),
                                    );
                                    ui.label(
                                        RichText::new(format!("Issuer: {}", cert.issuer))
                                            .font(FontId::monospace(11.0))
                                            .color(p.muted_fg),
                                    );
                                });
                                ui.add_space(4.0);
                                if let Some(der) = report.modern.cert_chain_der.get(i) {
                                    let fp = tls_pqc_audit::cert_helpers::sha256_colon_hex(der);
                                    let pem = tls_pqc_audit::cert_helpers::der_to_pem(der);
                                    ui.label(RichText::new(format!("SHA-256: {fp}")).font(FontId::monospace(10.5)));
                                    ui.horizontal(|ui| {
                                        if ui.small_button("Copy SHA-256").clicked() {
                                            ctx.copy_text(fp);
                                            self.status_note = format!("Copied SHA-256 for cert[{i}]");
                                        }
                                        if ui.small_button("Copy PEM").clicked() {
                                            ctx.copy_text(pem.clone());
                                            self.status_note = format!("Copied PEM for cert[{i}]");
                                        }
                                    });
                                    ui.add_space(4.0);
                                    egui::CollapsingHeader::new(format!("PEM [{i}]"))
                                        .default_open(i == 0)
                                        .show(ui, |ui| {
                                            card_frame(p.extreme_bg, p.border).show(ui, |ui| {
                                                ui.label(
                                                    RichText::new(pem)
                                                        .font(FontId::monospace(10.0)),
                                                );
                                            });
                                        });
                                }
                            });
                            ui.add_space(4.0);
                        }
                    }
                    InspectorTab::Compare => {
                        let cur_key = target_key(&report.host, report.port);
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut self.compare_selected, "Compare Selected (A vs B)");
                        });
                        if self.compare_selected {
                            let keys: Vec<String> = self
                                .reports
                                .iter()
                                .map(|r| target_key(&r.host, r.port))
                                .collect();
                            let left_key = self
                                .compare_left_key
                                .clone()
                                .or_else(|| keys.first().cloned());
                            let right_key = self
                                .compare_right_key
                                .clone()
                                .or_else(|| keys.get(1).cloned().or_else(|| keys.first().cloned()));
                            ui.horizontal(|ui| {
                                egui::ComboBox::from_label("A")
                                    .selected_text(left_key.as_deref().unwrap_or("-"))
                                    .show_ui(ui, |ui| {
                                        for k in &keys {
                                            if ui
                                                .selectable_label(left_key.as_ref() == Some(k), k)
                                                .clicked()
                                            {
                                                self.compare_left_key = Some(k.clone());
                                            }
                                        }
                                    });
                                egui::ComboBox::from_label("B")
                                    .selected_text(right_key.as_deref().unwrap_or("-"))
                                    .show_ui(ui, |ui| {
                                        for k in &keys {
                                            if ui
                                                .selectable_label(right_key.as_ref() == Some(k), k)
                                                .clicked()
                                            {
                                                self.compare_right_key = Some(k.clone());
                                            }
                                        }
                                    });
                            });
                            if let (Some(lk), Some(rk)) = (&left_key, &right_key) {
                                if let (Some(a), Some(b)) = (
                                    self.reports.iter().find(|r| target_key(&r.host, r.port) == *lk),
                                    self.reports.iter().find(|r| target_key(&r.host, r.port) == *rk),
                                ) {
                                    let diff = export::diff_reports(a, b);
                                    ui.columns(2, |cols| {
                                        let (left_cols, right_cols) = cols.split_at_mut(1);
                                        let render_card = |ui: &mut egui::Ui, rep: &ScanReport| {
                                            card_frame(p.card_bg, p.border).show(ui, |ui| {
                                                ui.strong(format!("{}:{}", rep.host, rep.port));
                                                ui.label(format!(
                                                    "Grade: {} ({}/100)",
                                                    rep.grade_report.grade, rep.grade_report.score
                                                ));
                                                ui.label(format!("PQC: {}", rep.grade_report.pqc_label));
                                                ui.label(format!(
                                                    "Protocol: {}",
                                                    rep.modern.protocol.as_deref().unwrap_or("none")
                                                ));
                                                ui.label(format!(
                                                    "Weak ciphers: {}",
                                                    rep.legacy.accepted_weak_ciphers.len()
                                                ));
                                            });
                                        };
                                        render_card(&mut left_cols[0], a);
                                        render_card(&mut right_cols[0], b);
                                    });
                                    ui.label(format!(
                                        "Delta (B - A): {:+} pts | Grade: {} -> {} | PQC changed: {} | Leaf match: {}",
                                        diff.score_delta,
                                        diff.left_grade,
                                        diff.right_grade,
                                        diff.pqc_changed,
                                        diff.leaf_sha256_match
                                    ));
                                }
                            }
                        }
                        if ui.button("Pin Current as Baseline").clicked() {
                            self.baseline_key = Some(cur_key.clone());
                            self.status_note = format!("Pinned baseline: {cur_key}");
                        }
                        if let Some(base_key) = &self.baseline_key {
                            if let Some(base) = self.reports.iter().find(|r| target_key(&r.host, r.port) == *base_key) {
                                let score_delta = report.grade_report.score as i32 - base.grade_report.score as i32;
                                ui.label(format!(
                                    "Baseline: {base_key} ({} {}) -> Current: {cur_key} ({} {}) | Score delta: {:+}",
                                    base.grade_report.grade, base.grade_report.score,
                                    report.grade_report.grade, report.grade_report.score,
                                    score_delta
                                ));
                                let base_fp = base.modern.cert_chain_der.first().map(|d| tls_pqc_audit::cert_helpers::sha256_colon_hex(d));
                                let cur_fp = report.modern.cert_chain_der.first().map(|d| tls_pqc_audit::cert_helpers::sha256_colon_hex(d));
                                ui.label(format!("Leaf SHA-256 match: {}", base_fp == cur_fp));
                            }
                        } else {
                            ui.label(RichText::new("No baseline pinned yet.").color(p.muted_fg));
                        }
                    }

                    InspectorTab::RawJson => {
                        ui.horizontal(|ui| {
                            ui.label("Filter:");
                            ui.text_edit_singleline(&mut self.json_filter);
                        });
                        ui.add_space(6.0);
                        let pretty = serde_json::to_string_pretty(report).unwrap_or_default();
                        let filtered: String = if self.json_filter.trim().is_empty() {
                            pretty
                        } else {
                            let needle = self.json_filter.to_lowercase();
                            pretty
                                .lines()
                                .filter(|l| l.to_lowercase().contains(&needle))
                                .collect::<Vec<_>>()
                                .join("\n")
                        };
                        card_frame(p.extreme_bg, p.border).show(ui, |ui| {
                            ui.label(RichText::new(filtered).font(FontId::monospace(11.5)));
                        });
                    }
                });
            });
    }
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 740.0])
            .with_min_inner_size([840.0, 540.0]),
        ..Default::default()
    };

    eframe::run_native(
        "TLS-PQC-Audit",
        options,
        Box::new(|_cc| Ok(Box::new(ScannerGui::default()))),
    )
}
