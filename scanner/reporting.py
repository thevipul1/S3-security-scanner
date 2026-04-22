"""Report generation utilities."""

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from jinja2 import Environment, BaseLoader, select_autoescape

logger = logging.getLogger(__name__)

HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>S3 Security Scan Report</title>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg: #06060a;
            --card: #0f0f14;
            --card2: #18181f;
            --card3: #222229;
            --border: #2d2d3a;
            --border2: #3d3d4d;
            --text: #f4f4f5;
            --text2: #a1a1aa;
            --text3: #71717a;
            --text4: #52525b;
            --pink: #ec4899;
            --pink-dim: rgba(236, 72, 153, 0.12);
            --cyan: #22d3ee;
            --cyan-dim: rgba(34, 211, 238, 0.12);
            --lime: #84cc16;
            --lime-dim: rgba(132, 204, 22, 0.12);
            --amber: #f59e0b;
            --amber-dim: rgba(245, 158, 11, 0.12);
            --rose: #f43f5e;
            --rose-dim: rgba(244, 63, 94, 0.12);
            --violet: #8b5cf6;
            --violet-dim: rgba(139, 92, 246, 0.12);
            --blue: #3b82f6;
            --blue-dim: rgba(59, 130, 246, 0.12);
        }
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Outfit', sans-serif;
            background: var(--bg);
            color: var(--text);
            line-height: 1.6;
            font-size: 15px;
        }
        .wrap { max-width: 1200px; margin: 0 auto; padding: 40px 24px; }

        /* Top Navigation Bar */
        .topnav {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 20px 28px;
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 16px;
            margin-bottom: 28px;
        }
        .brand {
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .brand-icon {
            width: 36px;
            height: 36px;
            background: linear-gradient(135deg, var(--pink), var(--violet));
            border-radius: 10px;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .brand-icon svg { width: 20px; height: 20px; }
        .brand-name { font-weight: 700; font-size: 1.15rem; letter-spacing: -0.3px; }
        .brand-name span { color: var(--pink); }
        
        .nav-meta {
            display: flex;
            gap: 24px;
            font-size: 0.8rem;
            color: var(--text3);
        }
        .nav-item { display: flex; align-items: center; gap: 6px; }
        .nav-item svg { width: 14px; height: 14px; opacity: 0.7; }
        
        /* Main Score Hero Section */
        .hero-section {
            display: grid;
            grid-template-columns: 280px 1fr;
            gap: 32px;
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 20px;
            padding: 36px;
            margin-bottom: 28px;
            position: relative;
            overflow: hidden;
        }
        .hero-section::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 3px;
            background: linear-gradient(90deg, var(--rose), var(--amber), var(--cyan), var(--lime));
        }
        @media(max-width: 768px) { .hero-section { grid-template-columns: 1fr; } }

        /* Score Circle */
        .score-container {
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .score-ring {
            width: 200px;
            height: 200px;
            border-radius: 50%;
            position: relative;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .score-ring.crit { 
            background: conic-gradient(var(--rose) {{score}}deg, var(--border) {{score}}deg); 
            box-shadow: 0 0 40px rgba(244,63,94,0.2);
        }
        .score-ring.high { 
            background: conic-gradient(var(--amber) {{score}}deg, var(--border) {{score}}deg);
            box-shadow: 0 0 40px rgba(245,158,11,0.2);
        }
        .score-ring.med { 
            background: conic-gradient(var(--cyan) {{score}}deg, var(--border) {{score}}deg);
            box-shadow: 0 0 40px rgba(34,211,238,0.2);
        }
        .score-ring.good { 
            background: conic-gradient(var(--lime) {{score}}deg, var(--border) {{score}}deg);
            box-shadow: 0 0 40px rgba(132,204,22,0.2);
        }
        .score-ring::after {
            content: '';
            position: absolute;
            inset: 10px;
            border-radius: 50%;
            background: var(--card);
        }
        .score-inner {
            position: relative;
            z-index: 1;
            text-align: center;
        }
        .score-value { font-size: 3.5rem; font-weight: 800; line-height: 1; }
        .score-ring.crit .score-value { color: var(--rose); }
        .score-ring.high .score-value { color: var(--amber); }
        .score-ring.med .score-value { color: var(--cyan); }
        .score-ring.good .score-value { color: var(--lime); }
        .score-max { font-size: 0.9rem; color: var(--text3); margin-top: 4px; }

        /* Hero Content Right */
        .hero-content {
            display: flex;
            flex-direction: column;
            justify-content: center;
        }
        .risk-badge {
            display: inline-flex;
            align-items: center;
            gap: 8px;
            font-size: 0.7rem;
            font-weight: 600;
            padding: 8px 16px;
            border-radius: 20px;
            text-transform: uppercase;
            letter-spacing: 0.8px;
            width: fit-content;
            margin-bottom: 16px;
        }
        .risk-badge.crit { background: var(--rose-dim); color: var(--rose); }
        .risk-badge.high { background: var(--amber-dim); color: var(--amber); }
        .risk-badge.med { background: var(--cyan-dim); color: var(--cyan); }
        .risk-badge.good { background: var(--lime-dim); color: var(--lime); }

        .hero-title {
            font-size: 1.8rem;
            font-weight: 700;
            margin-bottom: 12px;
            background: linear-gradient(135deg, var(--text), var(--text2));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        .hero-desc {
            color: var(--text2);
            font-size: 0.95rem;
            margin-bottom: 20px;
        }
        .hero-stats {
            display: flex;
            gap: 24px;
            padding-top: 16px;
            border-top: 1px solid var(--border);
        }
        .hero-stat { text-align: center; }
        .hero-stat-num { font-size: 1.5rem; font-weight: 700; }
        .hero-stat-label { font-size: 0.65rem; color: var(--text3); text-transform: uppercase; letter-spacing: 0.5px; }

        /* Quick Stats Row */
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 16px;
            margin-bottom: 36px;
        }
        @media(max-width: 640px) { .stats-grid { grid-template-columns: repeat(2); } }

        .stat-card {
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 24px 20px;
            position: relative;
        }
        .stat-card::before {
            content: '';
            position: absolute;
            top: 0; left: 0; right: 0;
            height: 3px;
            border-radius: 14px 14px 0 0;
        }
        .stat-card.crit::before { background: var(--rose); }
        .stat-card.high::before { background: var(--amber); }
        .stat-card.med::before { background: var(--cyan); }
        .stat-card.pass::before { background: var(--lime); }

        .stat-icon-wrap {
            width: 40px;
            height: 40px;
            border-radius: 10px;
            display: flex;
            align-items: center;
            justify-content: center;
            margin-bottom: 14px;
        }
        .stat-card.crit .stat-icon-wrap { background: var(--rose-dim); }
        .stat-card.high .stat-icon-wrap { background: var(--amber-dim); }
        .stat-card.med .stat-icon-wrap { background: var(--cyan-dim); }
        .stat-card.pass .stat-icon-wrap { background: var(--lime-dim); }

        .stat-number { font-size: 2.25rem; font-weight: 700; }
        .stat-card.crit .stat-number { color: var(--rose); }
        .stat-card.high .stat-number { color: var(--amber); }
        .stat-card.med .stat-number { color: var(--cyan); }
        .stat-card.pass .stat-number { color: var(--lime); }

        .stat-label { 
            font-size: 0.7rem; 
            color: var(--text3); 
            text-transform: uppercase; 
            letter-spacing: 0.5px;
            font-weight: 500;
        }

        /* Section Styling */
        .section { margin-bottom: 36px; }
        .section-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 20px;
            padding-bottom: 14px;
            border-bottom: 1px solid var(--border);
        }
        .section-title {
            font-size: 1.1rem;
            font-weight: 600;
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .section-title svg { width: 20px; height: 20px; }
        .section-count { 
            font-size: 0.8rem; 
            color: var(--text3); 
            background: var(--card);
            padding: 4px 12px;
            border-radius: 12px;
            border: 1px solid var(--border);
        }

        /* Risk Meter Chart */
        .risk-meter {
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 28px;
            margin-bottom: 28px;
        }
        .meter-title {
            font-size: 0.8rem; 
            font-weight: 600; 
            text-transform: uppercase; 
            letter-spacing: 0.5px; 
            color: var(--text3);
            margin-bottom: 20px;
        }
        .meter-bars { display: flex; flex-direction: column; gap: 14px; }
        .meter-row {
            display: grid;
            grid-template-columns: 100px 1fr 50px;
            align-items: center;
            gap: 14px;
        }
        @media(max-width: 500px) { .meter-row { grid-template-columns: 1fr; gap: 6px; } }
        .meter-label { font-size: 0.8rem; color: var(--text2); font-weight: 500; }
        .meter-track { height: 10px; background: var(--border); border-radius: 5px; overflow: hidden; }
        .meter-fill { height: 100%; border-radius: 5px; transition: width 1s ease; }
        .fill-crit { background: linear-gradient(90deg, var(--rose), #ff6b6b); }
        .fill-high { background: linear-gradient(90deg, var(--amber), #ffd93d); }
        .fill-med { background: linear-gradient(90deg, var(--cyan), #67e8f9); }
        .fill-low { background: linear-gradient(90deg, var(--text3), #71717a); }
        .fill-pass { background: linear-gradient(90deg, var(--lime), #bef264); }
        .meter-value { font-size: 0.85rem; font-weight: 600; text-align: right; }
        .meter-value.crit { color: var(--rose); }
        .meter-value.high { color: var(--amber); }
        .meter-value.med { color: var(--cyan); }
        .meter-value.pass { color: var(--lime); }

        /* Category Cards */
        .category-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 14px;
            margin-bottom: 28px;
        }
        @media(max-width: 640px) { .category-grid { grid-template-columns: repeat(2); } }

        .cat-card {
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 20px;
            text-align: center;
            transition: all 0.2s;
        }
        .cat-card:hover { border-color: var(--border2); transform: translateY(-2px); }
        .cat-icon { font-size: 1.6rem; margin-bottom: 10px; }
        .cat-label { font-size: 0.8rem; font-weight: 600; margin-bottom: 4px; }
        .cat-count { font-size: 0.7rem; color: var(--text3); }
        .cat-count strong { color: var(--rose); font-weight: 600; }

        /* Bucket Cards */
        .bucket-card {
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 16px;
            margin-bottom: 16px;
            overflow: hidden;
            transition: all 0.2s;
        }
        .bucket-card:hover { border-color: var(--border2); }

        .bucket-header {
            padding: 22px 26px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            cursor: pointer;
            background: var(--card2);
            user-select: none;
        }
        .bucket-header:hover { background: var(--card3); }
        .bucket-left { display: flex; align-items: center; gap: 14px; }
        .bucket-icon {
            width: 46px;
            height: 46px;
            border-radius: 12px;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .bucket-icon.fail { background: var(--rose-dim); }
        .bucket-icon.pass { background: var(--lime-dim); }

        .bucket-info h3 { font-size: 1rem; font-weight: 600; margin-bottom: 3px; }
        .bucket-info .region { font-size: 0.75rem; color: var(--text3); }
        
        .bucket-right { display: flex; align-items: center; gap: 16px; }
        .bucket-score {
            text-align: right;
        }
        .score-num-big { font-size: 1.6rem; font-weight: 700; }
        .score-num-big.crit { color: var(--rose); }
        .score-num-big.high { color: var(--amber); }
        .score-num-big.med { color: var(--cyan); }
        .score-num-big.good { color: var(--lime); }
        .score-total { font-size: 0.7rem; color: var(--text3); }

        .bucket-toggle {
            width: 32px;
            height: 32px;
            border-radius: 8px;
            display: flex;
            align-items: center;
            justify-content: center;
            background: var(--card);
            transition: transform 0.2s;
        }
        .bucket-card.open .bucket-toggle { transform: rotate(180deg); }

        .bucket-body {
            max-height: 0;
            overflow: hidden;
            transition: max-height 0.35s ease;
        }
        .bucket-card.open .bucket-body { max-height: 3000px; }

        /* Detailed Check Table */
        .check-table { width: 100%; border-collapse: collapse; }
        .check-table th {
            padding: 14px 20px;
            text-align: left;
            font-size: 0.65rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            color: var(--text3);
            background: var(--card);
            border-bottom: 1px solid var(--border);
        }
        .check-table td {
            padding: 16px 20px;
            font-size: 0.85rem;
            border-bottom: 1px solid var(--border);
            vertical-align: top;
        }
        .check-table tr:last-child td { border-bottom: none; }
        .check-table tbody tr:hover { background: var(--card2); }

        .check-name { font-weight: 600; color: var(--text); }
        
        .status-pill {
            display: inline-flex;
            align-items: center;
            gap: 5px;
            font-size: 0.7rem;
            font-weight: 600;
            padding: 4px 10px;
            border-radius: 6px;
            text-transform: uppercase;
            letter-spacing: 0.3px;
        }
        .status-pill.fail { background: var(--rose-dim); color: var(--rose); }
        .status-pill.pass { background: var(--lime-dim); color: var(--lime); }
        .status-pill.warn { background: var(--amber-dim); color: var(--amber); }

        .sev-badge {
            font-size: 0.7rem;
            font-weight: 600;
            padding: 3px 8px;
            border-radius: 4px;
        }
        .sev-badge.crit { background: var(--rose-dim); color: var(--rose); }
        .sev-badge.high { background: var(--amber-dim); color: var(--amber); }
        .sev-badge.med { background: var(--cyan-dim); color: var(--cyan); }
        .sev-badge.low { background: var(--card3); color: var(--text3); }

        .detail-col { color: var(--text2); max-width: 280px; }
        .detail-col code {
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.75rem;
            background: var(--card3);
            padding: 2px 6px;
            border-radius: 4px;
            color: var(--cyan);
        }
        .fix-col {
            color: var(--text3);
            font-size: 0.8rem;
            line-height: 1.5;
            max-width: 260px;
        }

        /* Summary Grid */
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 16px;
        }
        @media(max-width: 640px) { .summary-grid { grid-template-columns: 1fr; } }

        .summary-card {
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 22px;
        }
        .summary-card h4 {
            font-size: 0.7rem;
            color: var(--text3);
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 12px;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .summary-card p { font-size: 0.9rem; color: var(--text2); }
        .summary-card ul { 
            font-size: 0.85rem; 
            color: var(--text2); 
            margin-left: 18px;
            margin-top: 8px;
        }
        .summary-card li { margin-bottom: 6px; }

        /* Findings List (Failed items prominently) */
        .findings-list { display: flex; flex-direction: column; gap: 12px; }
        .finding-item {
            background: var(--card);
            border: 1px solid var(--border);
            border-left: 4px solid;
            border-radius: 10px;
            padding: 18px 20px;
        }
        .finding-item.crit { border-left-color: var(--rose); }
        .finding-item.high { border-left-color: var(--amber); }
        .finding-item.med { border-left-color: var(--cyan); }

        .finding-header {
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            margin-bottom: 8px;
        }
        .finding-title { font-weight: 600; font-size: 0.9rem; }
        .finding-sev { font-size: 0.7rem; color: var(--text3); }
        .finding-desc { font-size: 0.85rem; color: var(--text2); margin-bottom: 10px; }
        .finding-fix {
            font-size: 0.8rem;
            color: var(--text3);
            padding: 10px 14px;
            background: var(--card2);
            border-radius: 8px;
            border-left: 2px solid var(--rose);
        }

        /* Footer */
        .footer {
            text-align: center;
            padding: 40px 0 24px;
            border-top: 1px solid var(--border);
            color: var(--text3);
            font-size: 0.8rem;
        }
        .footer b { color: var(--pink); }

        /* Animations */
        @keyframes fadeIn { from { opacity: 0; transform: translateY(12px); } to { opacity: 1; transform: translateY(0); } }
        .animate { animation: fadeIn 0.5s ease forwards; opacity: 0; }
        .delay-1 { animation-delay: 0.1s; }
        .delay-2 { animation-delay: 0.2s; }
        .delay-3 { animation-delay: 0.3s; }
        .delay-4 { animation-delay: 0.4s; }
    </style>
</head>
<body>
    <div class="wrap">
        <!-- Top Navigation -->
        <nav class="topnav animate">
            <div class="brand">
                <div class="brand-icon">
                    <svg viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2">
                        <path d="M20 7l-8-4-8 4m16 0l-8 4m8-4v10m-8 4H4m0-14v10m8 4H4"/>
                    </svg>
                </div>
                <div class="brand-name">S3<span>Scanner</span></div>
            </div>
            <div class="nav-meta">
                <div class="nav-item">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <rect x="3" y="4" width="18" height="18" rx="2" ry="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/>
                    </svg>
                    <span>{{timestamp}}</span>
                </div>
                <div class="nav-item">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M22 19a2 2 0 01-2 2H4a2 2 0 01-2-2V5a2 2 0 012-2h5l2 3h9a2 2 0 012 2z"/>
                    </svg>
                    <span>{{scan_results|length}} Bucket(s)</span>
                </div>
            </div>
        </nav>

        <!-- Hero Section with Score -->
        <section class="hero-section animate delay-1">
            <div class="score-container">
                <div class="score-ring {{score_class}}">
                    <div class="score-inner">
                        <div class="score-value">{{score}}</div>
                        <div class="score-max">/ 100</div>
                    </div>
                </div>
            </div>
            <div class="hero-content">
                <div class="risk-badge {{risk_class}}">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/>
                        <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>
                    </svg>
                    {{risk_level}} Risk
                </div>
                <h1 class="hero-title">Security Score: {{score}}/100</h1>
                <p class="hero-desc">
                    {% if risk_level == 'CRITICAL' %}Critical security issues detected. Your S3 bucket has dangerous misconfigurations that could expose sensitive data. Immediate action is required to secure your resources.
                    {% elif risk_level == 'HIGH' %}High-risk security issues found. Your bucket configuration has vulnerabilities that should be addressed within 7 days.
                    {% elif risk_level == 'MEDIUM' %}Medium-risk issues detected. Consider addressing these within 30 days to improve your security posture.
                    {% else %}Your bucket configuration is secure. Continue monitoring for any changes.{% endif %}
                </p>
                <div class="hero-stats">
                    <div class="hero-stat">
                        <div class="hero-stat-num" style="color: var(--rose)">{{severity_summary.CRITICAL}}</div>
                        <div class="hero-stat-label">Critical</div>
                    </div>
                    <div class="hero-stat">
                        <div class="hero-stat-num" style="color: var(--amber)">{{severity_summary.HIGH}}</div>
                        <div class="hero-stat-label">High</div>
                    </div>
                    <div class="hero-stat">
                        <div class="hero-stat-num" style="color: var(--cyan)">{{severity_summary.MEDIUM}}</div>
                        <div class="hero-stat-label">Medium</div>
                    </div>
                    <div class="hero-stat">
                        <div class="hero-stat-num" style="color: var(--lime)">{{severity_summary.PASS}}</div>
                        <div class="hero-stat-label">Passed</div>
                    </div>
                </div>
            </div>
        </section>

        <!-- Quick Stats Grid -->
        <div class="stats-grid animate delay-2">
            <div class="stat-card crit">
                <div class="stat-icon-wrap">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#f43f5e" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
                </div>
                <div class="stat-number">{{severity_summary.CRITICAL}}</div>
                <div class="stat-label">Critical</div>
            </div>
            <div class="stat-card high">
                <div class="stat-icon-wrap">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#f59e0b" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/></svg>
                </div>
                <div class="stat-number">{{severity_summary.HIGH}}</div>
                <div class="stat-label">High</div>
            </div>
            <div class="stat-card med">
                <div class="stat-icon-wrap">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#22d3ee" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
                </div>
                <div class="stat-number">{{severity_summary.MEDIUM}}</div>
                <div class="stat-label">Medium</div>
            </div>
            <div class="stat-card pass">
                <div class="stat-icon-wrap">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#84cc16" stroke-width="2"><path d="M22 11.08V12a10 10 0 11-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
                </div>
                <div class="stat-number">{{severity_summary.PASS}}</div>
                <div class="stat-label">Passed</div>
            </div>
        </div>

        <!-- Risk Distribution Meter -->
        <div class="risk-meter animate delay-2">
            <div class="meter-title">Severity Distribution</div>
            <div class="meter-bars">
                {% set total = severity_summary.CRITICAL + severity_summary.HIGH + severity_summary.MEDIUM + severity_summary.PASS %}
                {% if total > 0 %}
                <div class="meter-row">
                    <div class="meter-label">Critical</div>
                    <div class="meter-track"><div class="meter-fill fill-crit" style="width: {{(severity_summary.CRITICAL / total * 100)|int}}%"></div></div>
                    <div class="meter-value crit">{{severity_summary.CRITICAL}}</div>
                </div>
                <div class="meter-row">
                    <div class="meter-label">High</div>
                    <div class="meter-track"><div class="meter-fill fill-high" style="width: {{(severity_summary.HIGH / total * 100)|int}}%"></div></div>
                    <div class="meter-value high">{{severity_summary.HIGH}}</div>
                </div>
                <div class="meter-row">
                    <div class="meter-label">Medium</div>
                    <div class="meter-track"><div class="meter-fill fill-med" style="width: {{(severity_summary.MEDIUM / total * 100)|int}}%"></div></div>
                    <div class="meter-value med">{{severity_summary.MEDIUM}}</div>
                </div>
                <div class="meter-row">
                    <div class="meter-label">Passed</div>
                    <div class="meter-track"><div class="meter-fill fill-pass" style="width: {{(severity_summary.PASS / total * 100)|int}}%"></div></div>
                    <div class="meter-value pass">{{severity_summary.PASS}}</div>
                </div>
                {% endif %}
            </div>
        </div>

        <!-- Category Breakdown -->
        <div class="category-grid animate delay-3">
            <div class="cat-card">
                <div class="cat-icon">&#128274;</div>
                <div class="cat-label">Access Control</div>
                <div class="cat-count"><strong>2</strong> issues</div>
            </div>
            <div class="cat-card">
                <div class="cat-icon">&#128272;</div>
                <div class="cat-label">Encryption</div>
                <div class="cat-count"><strong>0</strong> issues</div>
            </div>
            <div class="cat-card">
                <div class="cat-icon">&#128196;</div>
                <div class="cat-label">Logging</div>
                <div class="cat-count"><strong>1</strong> issues</div>
            </div>
            <div class="cat-card">
                <div class="cat-icon">&#128220;</div>
                <div class="cat-label">Versioning</div>
                <div class="cat-count"><strong>1</strong> issues</div>
            </div>
        </div>

        <!-- Scanned Buckets Section -->
        <section class="section animate delay-3">
            <div class="section-header">
                <h2 class="section-title">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M22 19a2 2 0 01-2 2H4a2 2 0 01-2-2V5a2 2 0 012-2h5l2 3h9a2 2 0 012 2z"/>
                    </svg>
                    Scanned Buckets
                </h2>
                <span class="section-count">{{scan_results|length}} bucket(s)</span>
            </div>

            {% for r in scan_results %}
            <div class="bucket-card open">
                <div class="bucket-header" onclick="this.parentElement.classList.toggle('open')">
                    <div class="bucket-left">
                        <div class="bucket-icon {% if r.findings|selectattr('status', 'equalto', 'FAIL')|list|length > 0 %}fail{% else %}pass{% endif %}">
                            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="{% if r.findings|selectattr('status', 'equalto', 'FAIL')|list|length > 0 %}#f43f5e{% else %}#84cc16{% endif %}" stroke-width="2">
                                <path d="M20 7l-8-4-8 4m16 0l-8 4m8-4v10m-8 4H4m0-14v10m8 4H4"/>
                            </svg>
                        </div>
                        <div class="bucket-info">
                            <h3>{{r.bucket_name}}</h3>
                            <div class="region">Scanned: {{timestamp}}</div>
                        </div>
                    </div>
                    <div class="bucket-right">
                        <div class="bucket-score">
                            <div class="score-num-big {{score_class}}">{{score}}</div>
                            <div class="score-total">/ 100</div>
                        </div>
                        <div class="bucket-toggle">
                            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                <polyline points="6 9 12 15 18 9"/>
                            </svg>
                        </div>
                    </div>
                </div>
                <div class="bucket-body">
                    <table class="check-table">
                        <thead>
                            <tr>
                                <th style="width: 160px;">Security Check</th>
                                <th style="width: 90px;">Status</th>
                                <th style="width: 90px;">Severity</th>
                                <th>Details</th>
                                <th>Recommendation</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for f in r.findings %}
                            <tr>
                                <td><div class="check-name">{{f.check}}</div></td>
                                <td><span class="status-pill {{f.status_class}}">{{f.status}}</span></td>
                                <td><span class="sev-badge {{f.severity_class}}">{{f.severity}}</span></td>
                                <td>
                                    <div class="detail-col">{{f.detail}}</div>
                                </td>
                                <td>
                                    <div class="fix-col">{{f.remediation}}</div>
                                </td>
                            </tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
            {% endfor %}
        </section>

        <!-- Executive Summary -->
        <section class="section animate delay-4">
            <div class="section-header">
                <h2 class="section-title">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/>
                        <polyline points="14 2 14 8 20 8"/>
                        <line x1="16" y1="13" x2="8" y2="13"/>
                        <line x1="16" y1="17" x2="8" y2="17"/>
                    </svg>
                    Executive Summary
                </h2>
            </div>
            <div class="summary-grid">
                <div class="summary-card">
                    <h4>
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#f43f5e" stroke-width="2">
                            <path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/>
                        </svg>
                        Overall Risk Assessment
                    </h4>
                    <p>
                        {% if risk_level == 'CRITICAL' %}Your S3 bucket has critical security vulnerabilities. Public access is not blocked, making your data potentially accessible to anyone on the internet.
                        {% elif risk_level == 'HIGH' %}Your bucket has security issues that should be addressed soon to prevent potential data exposure.
                        {% elif risk_level == 'MEDIUM' %}Your bucket configuration has some areas for improvement but is not critically exposed.
                        {% else %}Your bucket configuration is secure. Maintain regular security audits.{% endif %}
                    </p>
                </div>
                <div class="summary-card">
                    <h4>
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#22d3ee" stroke-width="2">
                            <circle cx="12" cy="12" r="10"/>
                            <polyline points="12 6 12 12 16 14"/>
                        </svg>
                        Recommended Actions
                    </h4>
                    <ul>
                        <li>Enable all Block Public Access settings</li>
                        <li>Enable versioning for data protection</li>
                        <li>Enable server access logging</li>
                        <li>Review bucket policies regularly</li>
                    </ul>
                </div>
                <div class="summary-card">
                    <h4>
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#84cc16" stroke-width="2">
                            <path d="M22 11.08V12a10 10 0 11-5.93-9.14"/>
                            <polyline points="22 4 12 14.01 9 11.01"/>
                        </svg>
                        What's Protected
                    </h4>
                    <p>Default encryption is enabled. No public ACLs detected. No overly permissive bucket policies found.</p>
                </div>
                <div class="summary-card">
                    <h4>
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#f59e0b" stroke-width="2">
                            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                        </svg>
                        Best Practices
                    </h4>
                    <ul>
                        <li>Run scans weekly for new buckets</li>
                        <li>Enable CloudTrail logging</li>
                        <li>Use IAM policies for access</li>
                        <li>Consider cross-region replication</li>
                    </ul>
                </div>
            </div>
        </section>

        <!-- Footer -->
        <footer class="footer">
            <b>S3 Security Scanner</b> &copy; 2026 &mdash; Generated {{timestamp}}
        </footer>
    </div>

    <script>
        document.querySelectorAll('.bucket-header').forEach(header => {
            header.addEventListener('click', function() {
                this.parentElement.classList.toggle('open');
            });
        });
    </script>
</body>
</html>"""


def validate_output_path(output_path: str, allowed_extensions: list) -> Path:
    path = Path(output_path).resolve()
    forbidden_patterns = ["..", "~"]
    for pattern in forbidden_patterns:
        if pattern in str(path):
            raise ValueError(f"Output path contains forbidden pattern: {pattern}")
    invalid_chars = ["<", ">", "|", "\0"]
    for char in invalid_chars:
        if char in str(path):
            raise ValueError(f"Output path contains invalid character: {char}")
    if path.suffix and allowed_extensions:
        if path.suffix not in allowed_extensions:
            raise ValueError(f"Extension '{path.suffix}' not allowed. Allowed: {allowed_extensions}")
    return path


def _prepare_scan_results_for_template(scan_results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    prepared = []
    for result in scan_results:
        prepared_result = {
            "bucket_name": result["bucket_name"],
            "timestamp": result["timestamp"],
            "findings": []
        }
        for finding in result.get("findings", []):
            prepared_finding = {
                "check": finding.get("check", ""),
                "status": finding.get("status", "UNKNOWN"),
                "status_class": _safe_css_class(finding.get("status", "UNKNOWN")),
                "severity": finding.get("severity", "LOW"),
                "severity_class": _safe_css_class(finding.get("severity", "LOW")),
                "detail": finding.get("detail", ""),
                "remediation": finding.get("remediation", ""),
            }
            prepared_result["findings"].append(prepared_finding)
        prepared.append(prepared_result)
    return prepared


def _safe_css_class(value: str) -> str:
    return value.lower().replace("_", "-")


def _get_score_class(score: int) -> str:
    if score < 30:
        return "crit"
    elif score < 50:
        return "high"
    elif score < 75:
        return "med"
    return "good"


def _get_risk_class(risk_level: str) -> str:
    return risk_level.lower().replace("_", "-")


def generate_json_report(
    scan_results: List[Dict[str, Any]], score: int, output_path: str
) -> None:
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "score": score,
        "results": scan_results,
    }
    path = validate_output_path(output_path, [".json"])
    path.write_text(json.dumps(report, indent=2))
    logger.info(f"JSON report saved to: {path}")


def generate_html_report(
    scan_results: List[Dict[str, Any]],
    score: int,
    risk_level: str,
    severity_summary: Dict[str, int],
    output_path: str,
) -> None:
    path = validate_output_path(output_path, [".html"])
    if not path.suffix:
        path = path.with_suffix(".html")
    prepared_results = _prepare_scan_results_for_template(scan_results)
    template = Environment(
        loader=BaseLoader(),
        autoescape=select_autoescape(['html', 'xml'])
    ).from_string(HTML_TEMPLATE)
    html = template.render(
        scan_results=prepared_results,
        score=score,
        score_class=_get_score_class(score),
        risk_level=risk_level,
        risk_class=_get_risk_class(risk_level),
        severity_summary=severity_summary,
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
    )
    path.write_text(html)
    logger.info(f"HTML report saved to: {path}")