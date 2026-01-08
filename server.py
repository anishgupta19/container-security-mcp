#!/usr/bin/env python3
"""
MCP Server for Docker Security Scanning with Trivy + Copacetic
Enhanced with Next.js security vulnerability fixes
"""

import json
import os
import subprocess
import tempfile
import hashlib
import shutil
from pathlib import Path
from typing import Dict, List, Any, Optional
import re

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="Container AI MCP Server")

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    repo_path: str
    severity_filter: Optional[List[str]] = ["CRITICAL", "HIGH"]
    apply_patches: Optional[bool] = False
    update_dockerfile: Optional[bool] = False

def find_dockerfiles(repo_path: str) -> List[str]:
    """Find all Dockerfiles in the repository."""
    dockerfiles = []
    for root, dirs, files in os.walk(repo_path):
        for file in files:
            if file.lower() == "dockerfile" or file.lower().startswith("dockerfile."):
                dockerfiles.append(os.path.join(root, file))
    return dockerfiles

def build_image(dockerfile_path: str, image_tag: str) -> bool:
    """Build Docker image from Dockerfile."""
    try:
        dockerfile_dir = os.path.dirname(dockerfile_path)
        result = subprocess.run(
            ["docker", "build", "-t", image_tag, "-f", dockerfile_path, dockerfile_dir],
            capture_output=True,
            text=True
        )
        if result.returncode != 0:
            print(f"Build failed: {result.stderr}")
            return False
        return True
    except Exception as e:
        print(f"Build error: {e}")
        return False

def scan_image(image_tag: str) -> Dict[str, Any]:
    """Scan Docker image with Trivy."""
    try:
        result = subprocess.run(
            ["trivy", "image", "--format", "json", image_tag],
            capture_output=True,
            text=True
        )
        if result.returncode != 0:
            return {"error": result.stderr}
        return json.loads(result.stdout)
    except Exception as e:
        return {"error": str(e)}

def apply_patches(image_tag: str, patched_tag: str) -> Dict[str, Any]:
    """Apply security patches using Copacetic."""
    try:
        # First, scan to get vulnerability report
        scan_result = scan_image(image_tag)
        if "error" in scan_result:
            return {"error": scan_result["error"]}
        
        # Save scan result to temp file for copa
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(scan_result, f)
            scan_file = f.name
        
        try:
            # Apply patches with copa
            result = subprocess.run(
                ["copa", "patch", "-i", image_tag, "-t", patched_tag, "-r", scan_file],
                capture_output=True,
                text=True
            )
            
            if result.returncode != 0:
                return {"error": result.stderr}
            
            # Verify patched image
            patched_scan = scan_image(patched_tag)
            return {
                "status": "applied",
                "scan_result": scan_result,
                "patched_scan": patched_scan,
                "copa_output": result.stdout
            }
        finally:
            os.unlink(scan_file)
    except Exception as e:
        return {"error": str(e)}

def analyze_dockerfile_for_nextjs(dockerfile_path: str) -> Dict[str, Any]:
    """Analyze Dockerfile for Next.js specific security issues and provide fixes."""
    with open(dockerfile_path, 'r') as f:
        content = f.read()
    
    issues = []
    recommendations = []
    fixes_applied = []
    
    # Check for Node.js/Next.js base image
    node_patterns = [
        r'FROM node:\d+',
        r'FROM node:\d+\.\d+',
        r'FROM node:\d+\.\d+\.\d+',
        r'FROM node:alpine',
        r'FROM node:slim'
    ]
    
    has_node_base = any(re.search(pattern, content, re.IGNORECASE) for pattern in node_patterns)
    
    # Check for Next.js specific patterns
    has_nextjs = False
    nextjs_patterns = [
        r'next\s*[\'"]',
        r'nextjs',
        r'create-next-app',
        r'npx\s+create-next-app'
    ]
    
    for pattern in nextjs_patterns:
        if re.search(pattern, content, re.IGNORECASE):
            has_nextjs = True
            break
    
    # If it's a Node.js/Next.js Dockerfile, provide specific recommendations
    if has_node_base or has_nextjs:
        # Check for outdated Node.js version
        node_version_match = re.search(r'FROM node:(\d+)', content, re.IGNORECASE)
        if node_version_match:
            node_version = int(node_version_match.group(1))
            if node_version < 18:
                issues.append(f"Outdated Node.js version {node_version}. Next.js 13+ requires Node.js 18+")
                recommendations.append("Update to Node.js 18 or later: FROM node:18-alpine")
                # Apply fix
                content = re.sub(
                    r'FROM node:\d+(?:\.\d+)*(?:-alpine|-slim|-bullseye)?',
                    'FROM node:18-alpine',
                    content,
                    flags=re.IGNORECASE
                )
                fixes_applied.append("Updated Node.js to version 18-alpine for security updates")
        
        # Check for running as root
        if 'USER root' in content or ('USER' not in content and 'RUN' in content):
            issues.append("Running as root user - security risk")
            recommendations.append("Add non-root user: RUN addgroup -g 1001 -S nodejs && adduser -S nextjs -u 1001")
            recommendations.append("Switch to non-root user: USER nextjs")
            
            # Find the best place to add user creation
            lines = content.split('\n')
            new_lines = []
            user_added = False
            
            for i, line in enumerate(lines):
                new_lines.append(line)
                # Add user creation after package installation but before app copy
                if 'RUN npm install' in line or 'RUN yarn install' in line or 'COPY package.json' in line:
                    if not user_added and i + 1 < len(lines) and 'COPY' in lines[i + 1]:
                        new_lines.append('')
                        new_lines.append('# Create non-root user for security')
                        new_lines.append('RUN addgroup -g 1001 -S nodejs && adduser -S nextjs -u 1001')
                        new_lines.append('')
                        user_added = True
            
            # Add USER directive before CMD/ENTRYPOINT
            if user_added:
                for i in range(len(new_lines)):
                    if new_lines[i].strip().startswith(('CMD', 'ENTRYPOINT')):
                        new_lines.insert(i, 'USER nextjs')
                        new_lines.insert(i, '')
                        fixes_applied.append("Added non-root user configuration")
                        break
            
            content = '\n'.join(new_lines)
        
        # Check for npm audit fix
        if 'RUN npm install' in content and 'npm audit fix' not in content:
            issues.append("Missing npm audit fix for vulnerability scanning")
            recommendations.append("Add: RUN npm audit fix --force || true")
            
            # Apply fix
            lines = content.split('\n')
            new_lines = []
            for line in lines:
                new_lines.append(line)
                if 'RUN npm install' in line and 'npm audit fix' not in line:
                    new_lines.append('RUN npm audit fix --force || true')
                    fixes_applied.append("Added npm audit fix for security updates")
            content = '\n'.join(new_lines)
        
        # Check for multi-stage build
        if content.count('FROM ') < 2:
            issues.append("Single-stage build - larger attack surface")
            recommendations.append("Use multi-stage build to reduce final image size")
            
            # Simple multi-stage conversion for Next.js
            if 'FROM node:' in content and 'EXPOSE 3000' in content:
                lines = content.split('\n')
                new_lines = []
                
                # Find the base FROM line
                for i, line in enumerate(lines):
                    if line.strip().startswith('FROM node:'):
                        # Replace with multi-stage
                        base_image = line.strip().replace('FROM ', '')
                        new_lines.append(f'# Build stage')
                        new_lines.append(f'FROM {base_image} AS builder')
                        new_lines.append('WORKDIR /app')
                        new_lines.append('COPY package*.json ./')
                        new_lines.append('RUN npm ci --only=production')
                        new_lines.append('COPY . .')
                        new_lines.append('RUN npm run build')
                        new_lines.append('')
                        new_lines.append('# Production stage')
                        new_lines.append(f'FROM {base_image}')
                        new_lines.append('WORKDIR /app')
                        new_lines.append('')
                        new_lines.append('# Copy built application')
                        new_lines.append('COPY --from=builder /app/.next ./.next')
                        new_lines.append('COPY --from=builder /app/public ./public')
                        new_lines.append('COPY --from=builder /app/package.json ./')
                        new_lines.append('')
                        new_lines.append('# Install only production dependencies')
                        new_lines.append('RUN npm ci --only=production')
                        new_lines.append('')
                        new_lines.append('# Non-root user')
                        new_lines.append('RUN addgroup -g 1001 -S nodejs && adduser -S nextjs -u 1001')
                        new_lines.append('USER nextjs')
                        new_lines.append('')
                        new_lines.append('EXPOSE 3000')
                        new_lines.append('CMD ["npm", "start"]')
                        fixes_applied.append("Converted to multi-stage build for better security")
                    else:
                        # Skip original lines that are replaced
                        if not any(keyword in line for keyword in ['WORKDIR', 'COPY', 'RUN npm', 'EXPOSE', 'CMD', 'ENTRYPOINT']):
                            new_lines.append(line)
                
                content = '\n'.join(new_lines)
    
    return {
        "has_nextjs": has_nextjs or has_node_base,
        "issues_found": issues,
        "recommendations": recommendations,
        "fixes_applied": fixes_applied,
        "updated_content": content if fixes_applied else None
    }

def update_dockerfile_with_security_fixes(dockerfile_path: str, nextjs_analysis: Dict[str, Any]) -> Dict[str, Any]:
    """Update Dockerfile with security fixes, with special handling for Next.js."""
    backup_path = f"{dockerfile_path}.backup"
    
    # Create backup
    shutil.copy2(dockerfile_path, backup_path)
    
    # Apply Next.js specific fixes if available
    if nextjs_analysis.get("updated_content"):
        with open(dockerfile_path, 'w') as f:
            f.write(nextjs_analysis["updated_content"])
        
        return {
            "status": "updated",
            "backup_created": backup_path,
            "fixes_applied": nextjs_analysis["fixes_applied"],
            "nextjs_specific": True
        }
    
    # Original security update logic for general Dockerfiles
    with open(dockerfile_path, 'r') as f:
        content = f.read()
    
    original_content = content
    changes = []
    
    # Add security updates based on base image
    base_images = {
        r'FROM ubuntu:': 'RUN apt-get update && apt-get upgrade -y && apt-get clean',
        r'FROM debian:': 'RUN apt-get update && apt-get upgrade -y && apt-get clean',
        r'FROM alpine:': 'RUN apk update && apk upgrade',
        r'FROM centos:': 'RUN yum update -y && yum clean all',
        r'FROM fedora:': 'RUN dnf update -y && dnf clean all',
        r'FROM rockylinux:': 'RUN yum update -y && yum clean all',
        r'FROM amzn:': 'RUN yum update -y && yum clean all',
        r'FROM opensuse/leap:': 'RUN zypper refresh && zypper update -y && zypper clean',
        r'FROM suse/': 'RUN zypper refresh && zypper update -y && zypper clean'
    }
    
    for pattern, update_cmd in base_images.items():
        if re.search(pattern, content, re.IGNORECASE):
            # Insert update command after FROM line
            lines = content.split('\n')
            new_lines = []
            for line in lines:
                new_lines.append(line)
                if re.search(pattern, line, re.IGNORECASE):
                    new_lines.append(update_cmd)
                    changes.append(f"Added security updates for {pattern.replace(':', '')} base image")
            content = '\n'.join(new_lines)
            break
    
    if content != original_content:
        with open(dockerfile_path, 'w') as f:
            f.write(content)
        
        return {
            "status": "updated",
            "backup_created": backup_path,
            "changes": changes
        }
    
    return {
        "status": "no_changes",
        "backup_created": backup_path,
        "changes": []
    }

def cleanup_images(image_tag: str, patched_tag: Optional[str] = None):
    """Clean up Docker images."""
    try:
        subprocess.run(["docker", "rmi", "-f", image_tag], capture_output=True)
        if patched_tag:
            subprocess.run(["docker", "rmi", "-f", patched_tag], capture_output=True)
    except:
        pass

@app.post("/mcp")
async def handle_mcp_request(request: ScanRequest):
    """Handle MCP scan requests with enhanced Next.js security analysis."""
    try:
        repo_path = os.path.expanduser(request.repo_path)
        if not os.path.exists(repo_path):
            raise HTTPException(status_code=400, detail="Repository path does not exist")
        
        dockerfiles = find_dockerfiles(repo_path)
        if not dockerfiles:
            return {
                "dockerfiles_found": 0,
                "message": "No Dockerfiles found in repository"
            }
        
        scan_results = []
        
        for dockerfile in dockerfiles:
            # Generate unique image tags
            file_hash = hashlib.md5(dockerfile.encode()).hexdigest()[:8]
            image_tag = f"mcp-scan-{file_hash}"
            patched_tag = f"{image_tag}:patched"
            
            # Analyze Dockerfile for Next.js specific issues
            nextjs_analysis = analyze_dockerfile_for_nextjs(dockerfile)
            
            # Build image
            if not build_image(dockerfile, image_tag):
                scan_results.append({
                    "dockerfile": dockerfile,
                    "error": "Failed to build Docker image",
                    "nextjs_analysis": nextjs_analysis
                })
                continue
            
            # Initial scan
            initial_scan = scan_image(image_tag)
            
            # Calculate severity breakdown
            severity_breakdown = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
            if isinstance(initial_scan, dict) and "Results" in initial_scan:
                for result in initial_scan["Results"]:
                    if "Vulnerabilities" in result:
                        for vuln in result["Vulnerabilities"]:
                            severity = vuln.get("Severity", "UNKNOWN").upper()
                            if severity in severity_breakdown:
                                severity_breakdown[severity] += 1
            
            total_vulns = sum(severity_breakdown.values())
            
            result = {
                "dockerfile": dockerfile,
                "vulnerabilities": {
                    "total": total_vulns,
                    "severity_breakdown": severity_breakdown,
                    "nextjs_analysis": nextjs_analysis
                }
            }
            
            # Apply patches if requested
            if request.apply_patches:
                patch_result = apply_patches(image_tag, patched_tag)
                result["vulnerabilities"]["patching_results"] = patch_result
                
                # Calculate after patching stats
                if "patched_scan" in patch_result and isinstance(patch_result["patched_scan"], dict):
                    after_breakdown = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
                    if "Results" in patch_result["patched_scan"]:
                        for scan_result in patch_result["patched_scan"]["Results"]:
                            if "Vulnerabilities" in scan_result:
                                for vuln in scan_result["Vulnerabilities"]:
                                    severity = vuln.get("Severity", "UNKNOWN").upper()
                                    if severity in after_breakdown:
                                        after_breakdown[severity] += 1
                    
                    after_total = sum(after_breakdown.values())
                    result["vulnerabilities"]["after_patching"] = {
                        "total": after_total,
                        "severity_breakdown": after_breakdown
                    }
                    
                    # Calculate fixed count
                    fixed_count = total_vulns - after_total
                    result["vulnerabilities"]["patching_results"]["fixed_count"] = max(0, fixed_count)
                    result["vulnerabilities"]["patching_results"]["original_vulnerabilities"] = total_vulns
                    result["vulnerabilities"]["patching_results"]["remaining_vulnerabilities"] = after_total
            
            # Update Dockerfile if requested
            if request.update_dockerfile:
                update_result = update_dockerfile_with_security_fixes(dockerfile, nextjs_analysis)
                result["vulnerabilities"]["dockerfile_updates"] = update_result
                
                # If Dockerfile was updated, rebuild and rescan
                if update_result.get("status") == "updated":
                    # Rebuild with updated Dockerfile
                    rebuild_tag = f"{image_tag}-updated"
                    if build_image(dockerfile, rebuild_tag):
                        updated_scan = scan_image(rebuild_tag)
                        
                        # Calculate updated severity breakdown
                        updated_breakdown = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
                        if isinstance(updated_scan, dict) and "Results" in updated_scan:
                            for scan_result in updated_scan["Results"]:
                                if "Vulnerabilities" in scan_result:
                                    for vuln in scan_result["Vulnerabilities"]:
                                        severity = vuln.get("Severity", "UNKNOWN").upper()
                                        if severity in updated_breakdown:
                                            updated_breakdown[severity] += 1
                        
                        update_result["vulnerabilities_after_update"] = {
                            "total": sum(updated_breakdown.values()),
                            "severity_breakdown": updated_breakdown
                        }
                        
                        # Clean up rebuilt image
                        cleanup_images(rebuild_tag)
            
            scan_results.append(result)
            
            # Cleanup images
            cleanup_images(image_tag, patched_tag if request.apply_patches else None)
        
        return {
            "dockerfiles_found": len(dockerfiles),
            "scan_results": scan_results,
            "nextjs_security_note": "Next.js Dockerfiles are now analyzed for specific security issues including Node.js version, root user, npm audit, and multi-stage builds."
        }
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": "Container AI MCP Server"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)