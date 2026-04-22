"""CLI entry point for S3 Security Scanner."""

import os
import sys
import time

import click
from botocore.exceptions import BotoCoreError, ClientError

from scanner import auth, discovery, reporting, risk, scanner


# ANSI Colors
R = "\033[91m"
G = "\033[92m"
Y = "\033[93m"
B = "\033[94m"
M = "\033[95m"
C = "\033[96m"
W = "\033[97m"
BO = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"


def dots(i):
    return "." * (i % 4)


@click.command()
@click.option("--profile", "-p", default=None)
@click.option("--region", "-r", default="us-east-1")
@click.option("--bucket", "-b", default=None)
@click.option("--all-buckets", "-a", is_flag=True)
@click.option("--output", "-o", default="my_report")
@click.option("--format", "-f", type=click.Choice(["json", "html", "both"]), default="both")
@click.option("--max-workers", "-w", default=10)
@click.option("--verbose", "-v", is_flag=True)
def main(profile, region, bucket, all_buckets, output, format, max_workers, verbose):
    # HEADER
    print(f"\n{BO}{M}")
    print("  ____  _  __  ____  __  ___   ____   __  __  _  __")
    print(" (  _ \( )(  )(  _ \(  )(  / \_)   (  _ \(  )(  )")
    print("  ) __/ )(__ (  ) _ ) )(__ (    )   ) __( )(__ (")
    print(" (__)  (____)(__/ \__/(____/    )   (__)  (____/")
    print(f"        {C}Security Scanner v2.0{RESET}")
    
    # CONFIG BOX
    print(f"\n{BO}+{'-' * 45}+{RESET}")
    print(f"|{RESET} {BO}CONFIGURATION{RESET}".ljust(48) + f"|{RESET}")
    print(f"+{'-' * 45}+{RESET}")
    print(f"|  {C}Region:{W}   {region:<25} Mode:{W}  Production{RESET}".ljust(48) + f"|{RESET}")
    print(f"+{'-' * 45}+{RESET}\n")
    
    try:
        # STEP 1: CONNECT
        print(f"{BO}[{C}01{RESET}]{BO} {G}CONNECTING{BO}{DIM} to AWS{dots(1)}{RESET}")
        print(f"       {DIM}Initializing boto3 session...{RESET}")
        s3 = auth.get_s3_client(profile=profile, region=region)
        print(f"       {G}>>>{RESET} {G}Connected!{RESET}")
        
        # STEP 2: PERMISSIONS
        time.sleep(0.2)
        print(f"\n{BO}[{C}02{RESET}]{BO} {G}VERIFYING{BO}{DIM} permissions{dots(2)}{RESET}")
        print(f"       {DIM}Checking IAM permissions...{RESET}")
        
        if not auth.validate_permissions(s3):
            print(f"       {R}>>>{RESET} {R}ACCESS DENIED!{RESET}")
            sys.exit(1)
        print(f"       {G}>>>{RESET} {G}All permissions OK!{RESET}")
        
        # STEP 3: DISCOVER
        time.sleep(0.2)
        print(f"\n{BO}[{C}03{RESET}]{BO} {G}DISCOVERING{BO}{DIM} buckets{dots(3)}{RESET}")
        print(f"       {DIM}Querying S3...{RESET}")
        
        buckets = discovery.discover_buckets(s3, bucket, all_buckets)
        
        if not buckets:
            print(f"       {Y}>>>{RESET} {Y}No buckets found!{RESET}")
            sys.exit(0)
        
        print(f"       {G}>>>{RESET} {G}Found {len(buckets)} bucket(s)!{RESET}")
        
        # STEP 4: SCAN
        print(f"\n{BO}[{C}04{RESET}]{BO} {G}SCANNING{BO}{DIM} security checks...{RESET}")
        print(f"       {Y}(Running security audit){RESET}\n")
        
        # TABLE
        dash = "-" * 30
        print(f"{BO}|{C} Bucket Name{dash[14:]} |{C} Status{dash[4:]} |{C} Issues |{C} OK{RESET}")
        print(f"+{dash}+{dash[:8]}+{dash[:6]}+{dash[:5]}")
        
        results = []
        for bn in buckets:
            r = scanner.scan_single_bucket(s3, bn)
            results.append(r)
            fail = sum(1 for f in r["findings"] if f["status"] == "FAIL")
            ok = sum(1 for f in r["findings"] if f["status"] == "PASS")
            
            bn_trunc = (bn[:28] + "...")[:28]
            
            if fail > 0:
                status = R + "FAIL" + RESET
                fc = R
            else:
                status = G + "PASS" + RESET
                fc = G
            
            print(f"  | {W}{bn_trunc:<28} | {status:<8} | {fc}{fail:<6} | {G}{ok:<5} |")
            time.sleep(0.2)
        
        print(f"+{dash}+{dash[:8]}+{dash[:6]}+{dash[:5]}\n")
        
        # SCORE
        score = risk.calculate_risk_score(results)
        level = risk.get_risk_level(score)
        summary = risk.get_severity_summary(results)
        
        if level == "CRITICAL":
            LC = R
        elif level == "HIGH":
            LC = Y
        elif level == "MEDIUM":
            LC = B
        else:
            LC = G
        
        print(f"  {BO}Security Score:{RESET} {LC}{BO}{score}/100{RESET} ({LC}{level}{RESET})")
        
        # SUMMARY
        c = summary['CRITICAL']
        h = summary['HIGH']
        m = summary['MEDIUM']
        p = summary['PASS']
        
        print(f"\n  {BO}Summary:{RESET}")
        
        # Mini bars
        total = c + h + m + p
        max_bar = 10
        
        for label, value, color in [("Critical", c, R), ("High", h, Y), ("Medium", m, B), ("Passed", p, G)]:
            if total > 0:
                filled = int((value / total) * max_bar)
                bar = color + "=" * filled + "-" * (max_bar - filled) + RESET
            else:
                bar = color + "-" * max_bar + RESET
            print(f"    {color}{label:<9}{RESET} {value:<3} [{bar}]")
        
        # STEP 5: SAVE
        print(f"\n{BO}[{C}05{RESET}]{BO} {G}SAVING{BO}{DIM} reports{dots(5)}{RESET}")
        
        if format in ("json", "both"):
            reporting.generate_json_report(results, score, output)
            print(f"       {G}>>>{RESET} {output}.json")
        
        if format in ("html", "both"):
            reporting.generate_html_report(results, score, level, summary, output)
            print(f"       {G}>>>{RESET} {output}.html")
        
        # DONE
        print(f"\n{BO}{G}+{'='*45}+{RESET}")
        print(f"  {G}>>>{RESET} {BO}{G}SCAN COMPLETE!{RESET} {G}<<<{RESET}")
        print(f"{BO}{G}+{'='*45}+{RESET}\n")
        
    except Exception as e:
        print(f"\n{R}>>>{RESET} {R}ERROR: {e}{RESET}")
        sys.exit(1)


if __name__ == "__main__":
    main()