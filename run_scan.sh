#!/bin/bash
#
# Quick Scan Script for Bupa E-Commerce Vulnerability Assessment
#
# Usage:
#   ./run_scan.sh                    # Run with default settings
#   ./run_scan.sh --quick            # Quick scan (single URL)
#   ./run_scan.sh --full             # Full comprehensive scan
#

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Default settings
PHONE="7023389450"
TIMEOUT=10
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUTPUT_FILE="vulnerability_assessment_${TIMESTAMP}.md"

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}Bupa E-Commerce Vulnerability Scanner${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""

# Check if Python is available
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}Error: Python 3 is not installed${NC}"
    exit 1
fi

# Check if required files exist
if [ ! -f "vulnerability_scanner.py" ]; then
    echo -e "${RED}Error: vulnerability_scanner.py not found${NC}"
    exit 1
fi

# Parse arguments
case "$1" in
    --quick)
        echo -e "${YELLOW}Running quick scan (single URL)...${NC}"
        python3 vulnerability_scanner.py \
            https://ecom.bupa.com.sa/en/sme-landing \
            --phone "$PHONE" \
            --timeout "$TIMEOUT" \
            --output "$OUTPUT_FILE"
        ;;
    --full)
        echo -e "${YELLOW}Running full comprehensive scan (all URLs)...${NC}"
        python3 vulnerability_scanner.py \
            https://ecom.bupa.com.sa/en/sme-landing \
            https://ecom.bupa.com.sa/ar/sme-landing \
            --phone "$PHONE" \
            --timeout "$TIMEOUT" \
            --output "$OUTPUT_FILE"
        ;;
    --help|-h)
        echo "Usage: $0 [OPTION]"
        echo ""
        echo "Options:"
        echo "  (no args)   Run default scan"
        echo "  --quick     Quick scan (single URL)"
        echo "  --full      Full comprehensive scan (all URLs)"
        echo "  --help      Show this help message"
        echo ""
        echo "Examples:"
        echo "  $0                # Default scan"
        echo "  $0 --quick        # Quick scan"
        echo "  $0 --full         # Full scan"
        exit 0
        ;;
    *)
        echo -e "${YELLOW}Running default scan...${NC}"
        python3 vulnerability_scanner.py \
            https://ecom.bupa.com.sa/en/sme-landing \
            https://ecom.bupa.com.sa/ar/sme-landing \
            --phone "$PHONE" \
            --timeout "$TIMEOUT" \
            --output "$OUTPUT_FILE"
        ;;
esac

echo ""
echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN}Scan completed!${NC}"
echo -e "${GREEN}Report: $OUTPUT_FILE${NC}"
echo -e "${GREEN}========================================${NC}"
