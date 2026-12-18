import React, { useState, useEffect, useRef } from 'react';
import { 
  Shield, 
  Terminal as TerminalIcon, 
  Radio, 
  AlertTriangle, 
  CheckCircle, 
  Activity, 
  Globe, 
  Play, 
  Server, 
  Zap, 
  Filter, 
  EyeOff, 
  Cpu, 
  ExternalLink, 
  Code2, 
  KeyRound, 
  FileCode,
  Bug,
  Lock,
  Layers,
  ChevronDown,
  Info,
  Copy,
  FolderGit2,
  Database,
  Flame,
  Search,
  Check,
  Compass,
  FileCheck2,
  Trash2
} from 'lucide-react';

export default function App() {
  const [target, setTarget] = useState('www.pornbox.com');
  const [mode, setMode] = useState('Aggressive');
  const [activeMenu, setActiveMenu] = useState('Terminal'); 
  
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(69);
  const [scanTimer, setScanTimer] = useState('77:00');
  const [seconds, setSeconds] = useState(4620);
  const [autoScroll, setAutoScroll] = useState(true);

  // Terminal logs pré-populados estilo AveOne
  const [logs, setLogs] = useState([
    { text: "JSLUICE: Analisando ate 200 arquivos JS (timeout total: 600s)...", type: "play", time: "00:21:08" },
    { text: "RETIRE/FINGERPRINT: Verificando bibliotecas JS vulneráveis (38 arquivos)...", type: "play", time: "00:21:08" },
    { text: "SECRETFINDER: Analisando 80 arquivos JS para chaves de API e segredos...", type: "play", time: "00:21:08" },
    { text: "•••: Downloading JS files + scanning com todos os detectores...", type: "play", time: "00:21:08" },
    { text: "TOKENHUNTER: crawling https://tour1.pornbox.com (max=50 páginas, to=120s)...", type: "play", time: "00:21:08" },
    { text: "JSTOKEN: Extraindo Bearer/API tokens de chunk.js (prioriza arquivos grandes)...", type: "play", time: "00:21:08" },
    { text: "JSTOKEN: 0 achados → js_secrets.txt", type: "check", time: "00:21:31" },
    { text: "FASE 3.5: aguardando JS tools (30s / 700s)...", type: "hourglass", time: "00:21:38" },
    { text: "RETIRE: 9 achados", type: "alert_badge", time: "00:21:54" },
    { text: "FASE 3.5: aguardando JS tools (60s / 700s)...", type: "hourglass", time: "00:22:08" },
    { text: "FASE 3.5: aguardando JS tools (90s / 700s)...", type: "hourglass", time: "00:22:38" },
    { text: "TOKENHUNTER: 0 tokens encontrados em https://tour1.pornbox.com", type: "info_blue", time: "00:23:08" },
    { text: "FASE 3.5: aguardando JS tools (120s / 700s)...", type: "hourglass", time: "00:23:08" },
    { text: "FASE 3.5: aguardando JS tools (150s / 700s)...", type: "hourglass", time: "00:23:38" },
    { text: "FASE 3.5: aguardando JS tools (180s / 700s)...", type: "hourglass", time: "00:24:08" },
    { text: "FASE 3.5: aguardando JS tools (210s / 700s)...", type: "hourglass", time: "00:24:38" },
    { text: "FASE 3.5: aguardando JS tools (240s / 700s)...", type: "hourglass", time: "00:25:08" },
    { text: "FASE 3.5: aguardando JS tools (270s / 700s)...", type: "hourglass", time: "00:25:38" },
    { text: "FASE 3.5: aguardando JS tools (300s / 700s)...", type: "hourglass", time: "00:26:08" },
    { text: "•••: Analisando arquivos .js (só .js filtrados)...", type: "play", time: "00:26:19" },
    { text: "•••: 20007 total | 228 endpoints de API salvos em linkfinder_api.txt", type: "check", time: "00:26:25" },
    { text: "FASE 3.5: JS Analysis concluída (hard cap: 700s)", type: "check", time: "00:26:26" },
    { text: "DEEP SECRET SCAN: Varrendo conteúdo de JS com regex de alta precisão...", type: "play", time: "00:26:26" },
    { text: "DEEP SECRET SCAN: 0 secrets encontrados", type: "check", time: "00:26:51" }
  ]);

  const terminalEndRef = useRef(null);

  useEffect(() => {
    if (autoScroll && terminalEndRef.current) {
      terminalEndRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [logs, autoScroll]);

  // Timer dinâmico
  useEffect(() => {
    let interval = null;
    if (isScanning) {
      interval = setInterval(() => {
        setSeconds(s => {
          const next = s + 1;
          const mins = String(Math.floor(next / 60)).padStart(2, '0');
          const secs = String(next % 60).padStart(2, '0');
          setScanTimer(`${mins}:${secs}`);
          return next;
        });
      }, 1000);
    } else {
      clearInterval(interval);
    }
    return () => clearInterval(interval);
  }, [isScanning]);

  const handleStartScan = async () => {
    const authorized = window.confirm(
      `Confirmo que ${target} está dentro de um escopo autorizado (programa de bug bounty, ativo próprio ou cliente que autorizou).`
    );
    if (!authorized) return;
    setIsScanning(true);
    setScanProgress(70);

    const now = new Date().toLocaleTimeString();
    setLogs(prev => [
      ...prev,
      { text: `SCAN DISPARADO: Iniciando varredura profunda para ${target}...`, type: 'play', time: now }
    ]);

    try {
      // Chama o backend real
      const pfRes = await fetch('http://localhost:8000/api/preflight', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: target.startsWith('http') ? target : `https://${target}`, mode, i_have_authorization: true })
      });
      const pf = await pfRes.json();
      
      setLogs(prev => [
        ...prev,
        { text: `PREFLIGHT: WAF Cloudflare ${pf.cloudflare_waf.has_cloudflare ? 'detectado (adaptando rate limit)' : 'não detectado'}`, type: 'check', time: new Date().toLocaleTimeString() }
      ]);
    } catch (err) {
      setLogs(prev => [
        ...prev,
        { text: `Erro de conexão: ${err.message}`, type: 'alert_badge', time: new Date().toLocaleTimeString() }
      ]);
    } finally {
      setIsScanning(false);
      setScanProgress(100);
    }
  };

  return (
    <div className="flex h-screen w-screen bg-[#03060d] text-slate-300 font-tech overflow-hidden select-none">
      
      {/* SIDEBAR ESQUERDA - IDÊNTICA AO PRINT 2 */}
      <aside className="w-52 border-r border-[#151c2e] bg-[#070b14] flex flex-col justify-between z-10">
        <div className="p-3">
          
          {/* MODO AGRESSIVO TOPO */}
          <div className="mb-3">
            <div className="bg-[#120712] border border-rose-800/80 text-rose-400 text-[10px] px-2 py-1.5 rounded font-tech font-bold flex items-center justify-between">
              <span>Agressivo · ~150+ min · SCAN</span>
              <span className="text-rose-500">▶</span>
            </div>
          </div>

          {/* PROGRESS RING V3.6.0 */}
          <div className="flex flex-col items-center justify-center pt-1 pb-3">
            <div className="text-cyan-400 font-bold font-tech tracking-widest text-[11px] mb-1.5">v3.6.0</div>
            <div className="relative w-20 h-20 flex items-center justify-center">
              <svg className="w-full h-full transform -rotate-90" viewBox="0 0 36 36">
                <path
                  className="text-slate-800/90"
                  strokeWidth="3.5"
                  stroke="currentColor"
                  fill="none"
                  d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                />
                <path
                  className="text-cyan-400 transition-all duration-500"
                  strokeDasharray={`${scanProgress}, 100`}
                  strokeWidth="3.8"
                  strokeLinecap="round"
                  stroke="currentColor"
                  fill="none"
                  d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                />
              </svg>
              <div className="absolute flex flex-col items-center justify-center">
                <span className="text-xl font-black font-tech text-cyan-300">{scanProgress}</span>
                <span className="text-[9px] text-cyan-500/80 -mt-1 font-bold">%</span>
              </div>
            </div>
            <span className="text-[9px] text-slate-500 font-tech tracking-widest mt-1 uppercase">SCAN PROGRESS</span>
          </div>

          {/* SCAN CONFIGURATION (BOX COM BORDA VERMELHA) */}
          <div className="bg-[#0b101d] p-2 rounded-lg border border-rose-950/70 mb-3">
            <div className="text-[9px] text-rose-500/80 font-bold tracking-wider uppercase mb-1 flex items-center space-x-1">
              <span>⚙ SCAN CONFIGURATION</span>
            </div>
            
            <div className="text-[9px] text-slate-500 font-bold uppercase mb-1">TARGET</div>
            <div className="relative mb-2">
              <div className="absolute left-2 top-2 text-rose-500 text-[10px]">🌐</div>
              <input
                type="text"
                value={target}
                onChange={e => setTarget(e.target.value)}
                className="w-full bg-[#050811] border border-rose-900/40 rounded pl-6 pr-2 py-1 text-xs text-slate-200 font-tech focus:outline-none focus:border-rose-500"
              />
            </div>

            <div className="text-[9px] text-slate-500 font-bold uppercase mb-1">MODE</div>
            <select
              value={mode}
              onChange={e => setMode(e.target.value)}
              className="w-full bg-[#050811] border border-[#1b253d] rounded px-2 py-1 text-xs text-slate-300 font-tech focus:outline-none focus:border-cyan-500 mb-2.5"
            >
              <option value="Aggressive">Aggressive</option>
              <option value="Standard">Standard</option>
            </select>

            {/* SWITCH 3D OFF / ON E LIXEIRA (IGUALZINHO AO PRINT) */}
            <div className="flex items-center space-x-2">
              <div className="flex-1 flex h-8 rounded border border-rose-900/60 overflow-hidden shadow-inner">
                <div className="w-1/2 bg-[#2d0f19] flex items-center justify-center text-[10px] font-bold text-rose-300/60">
                  OFF
                </div>
                <button 
                  onClick={handleStartScan}
                  disabled={isScanning}
                  className="w-1/2 bg-[#00ff88] hover:bg-[#00e67a] flex items-center justify-center text-[11px] font-black text-slate-950 transition tracking-wider"
                >
                  ON
                </button>
              </div>

              <button 
                onClick={() => { setLogs([]); setScanProgress(0); }}
                className="w-8 h-8 bg-[#09101d] border border-cyan-900/50 hover:border-rose-500/50 rounded flex items-center justify-center text-cyan-400 hover:text-rose-400 transition"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {/* MENUS LATERAIS (IGUAIS AO PRINT) */}
          <div className="space-y-2.5 text-xs">
            {/* GENERAL */}
            <div>
              <span className="text-[9px] tracking-wider text-slate-600 font-bold uppercase">GENERAL</span>
              <div className="mt-1 space-y-1">
                <button 
                  onClick={() => setActiveMenu('Dashboard')}
                  className={`w-full flex items-center space-x-2 px-2 py-1 rounded transition text-[11px] ${
                    activeMenu === 'Dashboard' 
                      ? 'bg-cyan-500/20 text-cyan-400 font-bold' 
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Activity className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Dashboard</span>
                </button>

                {/* TERMINAL COM CAIXA VERDE / BORDA NEON (ATIVO NO PRINT) */}
                <button 
                  onClick={() => setActiveMenu('Terminal')}
                  className="w-full flex items-center justify-between px-2.5 py-1.5 rounded-lg border border-[#00ff88]/60 bg-[#00ff88]/10 text-[#00ff88] font-bold text-[11px] shadow-[0_0_10px_rgba(0,255,136,0.15)]"
                >
                  <div className="flex items-center space-x-2">
                    <span className="font-tech text-xs">&gt;_</span>
                    <span>Terminal</span>
                  </div>
                  <span className="w-2 h-2 rounded-full bg-[#00ff88] shadow-[0_0_8px_#00ff88]"></span>
                </button>
              </div>
            </div>

            {/* RECONNAISSANCE */}
            <div>
              <span className="text-[9px] tracking-wider text-slate-600 font-bold uppercase">RECONNAISSANCE</span>
              <div className="mt-1 space-y-1">
                <button 
                  onClick={() => setActiveMenu('Recon+')}
                  className="w-full flex items-center space-x-2 px-2 py-1 text-slate-400 hover:text-slate-200 text-[11px]"
                >
                  <Globe className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Recon+</span>
                </button>
                <button 
                  onClick={() => setActiveMenu('FFUF')}
                  className="w-full flex items-center space-x-2 px-2 py-1 text-slate-400 hover:text-slate-200 text-[11px]"
                >
                  <Zap className="w-3.5 h-3.5 text-amber-400" />
                  <span>FFUF</span>
                </button>
              </div>
            </div>

            {/* VULNERABILITIES */}
            <div>
              <span className="text-[9px] tracking-wider text-slate-600 font-bold uppercase">VULNERABILITIES</span>
              <div className="mt-1 space-y-1">
                <button 
                  onClick={() => setActiveMenu('Vulns')}
                  className="w-full flex items-center space-x-2 px-2 py-1 text-rose-400 hover:text-rose-300 text-[11px]"
                >
                  <Bug className="w-3.5 h-3.5 text-rose-500" />
                  <span>Vulns</span>
                </button>
                <button 
                  onClick={() => setActiveMenu('Analysis')}
                  className="w-full flex items-center space-x-2 px-2 py-1 text-pink-400 hover:text-pink-300 text-[11px]"
                >
                  <Flame className="w-3.5 h-3.5 text-pink-500" />
                  <span>Analysis</span>
                </button>
              </div>
            </div>

            {/* PROOF OF CONCEPT */}
            <div>
              <span className="text-[9px] tracking-wider text-slate-600 font-bold uppercase">PROOF OF CONCEPT</span>
              <div className="mt-1">
                <button 
                  onClick={() => setActiveMenu('PoC Lab')}
                  className="w-full flex items-center space-x-2 px-2.5 py-1.5 rounded-lg border border-amber-600/50 bg-amber-950/20 text-amber-400 font-bold text-[11px]"
                >
                  <Flame className="w-3.5 h-3.5 text-amber-500 fill-current" />
                  <span>PoC Lab</span>
                </button>
              </div>
            </div>

            {/* TOOLS */}
            <div>
              <span className="text-[9px] tracking-wider text-slate-600 font-bold uppercase">TOOLS</span>
              <div className="mt-1 space-y-1">
                <button 
                  onClick={() => setActiveMenu('Tokens')}
                  className="w-full flex items-center space-x-2 px-2 py-1 text-yellow-400 hover:text-yellow-300 text-[11px]"
                >
                  <KeyRound className="w-3.5 h-3.5 text-yellow-400" />
                  <span>Tokens</span>
                </button>
                <button 
                  onClick={() => setActiveMenu('Key Validator')}
                  className="w-full flex items-center space-x-2 px-2 py-1 text-emerald-400 hover:text-emerald-300 text-[11px]"
                >
                  <FileCheck2 className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Key Validator</span>
                </button>
              </div>
            </div>

          </div>
        </div>
      </aside>

      {/* ÁREA PRINCIPAL */}
      <div className="flex-1 flex flex-col overflow-hidden bg-[#05070e]">
        
        {/* TOPBAR IDÊNTICA AO PRINT 1 */}
        <header className="h-11 border-b border-[#151c2e] bg-[#070b14] px-3 flex items-center justify-between select-none">
          <div className="flex items-center space-x-2">
            <div className="w-6 h-6 rounded bg-cyan-950 border border-cyan-800 flex items-center justify-center text-cyan-400 font-bold text-xs">
              ⚡
            </div>
            <div className="w-6 h-6 rounded bg-slate-900 border border-slate-800 flex items-center justify-center text-slate-400 text-xs">
              🌐
            </div>
            <button className="bg-cyan-600/80 hover:bg-cyan-500 text-slate-950 font-bold px-2 py-0.5 rounded text-[11px]">
              👥 COMUNIDADE
            </button>
          </div>

          <div className="flex items-center space-x-2 text-xs">
            <div className="flex items-center space-x-1.5 bg-[#0c1222] border border-[#1b253d] px-2 py-0.5 rounded text-[11px]">
              <span className="text-amber-400 font-bold">HUNTERS BOARD</span>
              <span className="bg-amber-950 text-amber-300 border border-amber-800 px-1 rounded text-[10px]">🥈 #2</span>
              <span className="text-cyan-400 font-bold">537 pts ›</span>
            </div>

            <div className="bg-[#0c1222] border border-slate-800 px-2 py-0.5 rounded text-slate-400 text-[10px]">
              ORIGINAL
            </div>

            <div className="bg-[#0c1222] border border-slate-800 px-2 py-0.5 rounded text-slate-400 text-[10px]">
              HISTÓRICO 15
            </div>

            <div className="bg-[#061529] border border-cyan-700/80 text-cyan-300 font-bold font-tech px-2.5 py-0.5 rounded text-xs tracking-wider">
              {scanTimer}
            </div>

            <div className="w-6 h-6 rounded bg-amber-950/60 border border-amber-800/80 flex items-center justify-center text-amber-400 text-xs">
              💥
            </div>

            <div className="flex items-center space-x-1 bg-cyan-950/60 border border-cyan-800/80 px-2 py-0.5 rounded text-cyan-300 text-[11px]">
              <span className="w-1.5 h-1.5 rounded-full bg-cyan-400"></span>
              <span>Sykes</span>
            </div>

            <button className="bg-rose-950/60 border border-rose-800/80 text-rose-400 px-2 py-0.5 rounded text-[10px] font-bold">
              SAIR
            </button>
          </div>
        </header>

        {/* TERMINAL AO VIVO - IDÊNTICO AO PRINT 1 */}
        {activeMenu === 'Terminal' && (
          <div className="flex-1 flex flex-col p-4 bg-[#03060d] overflow-hidden">
            
            {/* TERMINAL HEADER COM CONTROLES */}
            <div className="flex items-center justify-between pb-2 mb-2 border-b border-[#162138] select-none">
              <div className="flex items-center space-x-2">
                <span className="text-[#00ff88] font-tech text-base font-bold">&gt;_</span>
                <span className="text-[#00ff88] font-tech font-bold text-sm tracking-wide">TERMINAL · PIPELINE AO VIVO</span>
                <span className="flex items-center space-x-1 text-[10px] text-slate-500 font-tech">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#00ff88]"></span>
                  <span>AO VIVO</span>
                </span>
              </div>

              <div className="flex items-center space-x-3 text-xs font-tech">
                <label className="flex items-center space-x-1.5 text-slate-300 cursor-pointer">
                  <input 
                    type="checkbox" 
                    checked={autoScroll} 
                    onChange={e => setAutoScroll(e.target.checked)} 
                    className="accent-[#00ff88] rounded"
                  />
                  <span className="text-[11px] text-[#00ff88]">auto-scroll</span>
                </label>

                <button 
                  onClick={() => navigator.clipboard.writeText(logs.map(l => l.text).join('\n'))}
                  className="bg-[#0b101d] hover:bg-[#121a2f] border border-[#1b253d] px-2.5 py-0.5 rounded text-slate-300 hover:text-white text-[11px] transition"
                >
                  copiar
                </button>

                <button 
                  onClick={() => setLogs([])}
                  className="bg-[#0b101d] hover:bg-rose-950/50 border border-[#1b253d] hover:border-rose-800 px-2.5 py-0.5 rounded text-slate-300 hover:text-rose-400 text-[11px] transition"
                >
                  limpar
                </button>
              </div>
            </div>

            {/* ÁREA DOS LOGS COM RENDERIZAÇÃO ESTILIZADA (ICONES VERDE, PLAY, RETIRE) */}
            <div className="flex-1 overflow-y-auto font-tech text-[12px] space-y-1.5 pr-2 select-text">
              {logs.map((log, index) => (
                <div key={index} className="flex items-start space-x-2 leading-relaxed">
                  <span className="text-slate-600 select-none font-mono">[{log.time}]</span>
                  
                  {log.type === 'play' && (
                    <span className="text-slate-400 select-none">▶</span>
                  )}
                  {log.type === 'check' && (
                    <span className="text-[#00ff88] select-none font-bold">✅</span>
                  )}
                  {log.type === 'hourglass' && (
                    <span className="text-slate-400 select-none">⏳</span>
                  )}
                  {log.type === 'info_blue' && (
                    <span className="text-cyan-400 select-none">ℹ️</span>
                  )}

                  {log.type === 'alert_badge' ? (
                    <div className="flex items-center space-x-2">
                      <span className="text-rose-500 font-bold select-none">🚨</span>
                      <span className="bg-[#4a121a] text-rose-200 border border-rose-700/60 px-1.5 py-0.2 rounded text-[11px] font-bold">
                        {log.text}
                      </span>
                    </div>
                  ) : (
                    <span className={
                      log.type === 'check' ? 'text-slate-200' :
                      log.type === 'play' ? 'text-slate-300' :
                      log.text.includes('RequestsDependencyWarning') ? 'text-amber-400 text-[11px]' :
                      'text-slate-400'
                    }>
                      {log.text}
                    </span>
                  )}
                </div>
              ))}
              <div ref={terminalEndRef} />
            </div>

          </div>
        )}

        {/* OUTROS MENUS (CASO O USUÁRIO CLIQUE NA SIDEBAR) */}
        {activeMenu !== 'Terminal' && (
          <div className="p-6 text-center text-slate-500 font-tech text-xs">
            Navegando na aba <strong className="text-cyan-400">{activeMenu}</strong>. Clique em <strong>Terminal</strong> na barra lateral para voltar ao console ao vivo!
          </div>
        )}

      </div>
    </div>
  );
}
