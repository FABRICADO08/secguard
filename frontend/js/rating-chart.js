/*
|--------------------------------------------------------------------------
| Rating history chart
|--------------------------------------------------------------------------
| points: [{ at, rating }] oldest first. Shared by the portfolio and system pages.
*/

const CHART = { width: 640, height: 200, left: 36, right: 10, top: 16, bottom: 20 };


function chartX(index, count) {
    const span = CHART.width - CHART.left - CHART.right;

    return CHART.left + (count < 2 ? span : (index / (count - 1)) * span);
}


function chartY(rating) {
    const span = CHART.height - CHART.top - CHART.bottom;

    return CHART.top + (1 - (Math.min(Math.max(rating, 0), 5) - 0) / 5) * span;
}


function trendGrid() {
    return [1, 2, 3, 4, 5].map(level => `
        <line x1="${CHART.left}" x2="${CHART.width - CHART.right}"
            y1="${chartY(level)}" y2="${chartY(level)}" class="trend__grid"/>
        <text x="4" y="${chartY(level) + 4}" class="trend__label">${level}</text>
    `).join("");
}


function ratingChart(points) {
    if (points.length < 2) {
        return '<p class="muted">The history appears after a system has been scanned twice.</p>';
    }

    const coordinates = points.map(
        (point, index) => `${chartX(index, points.length).toFixed(1)},${chartY(point.rating).toFixed(1)}`
    );
    const last = points[points.length - 1];
    const summary = `Portfolio security rating from ${points[0].rating.toFixed(1)} to ${last.rating.toFixed(1)} over ${points.length} scans.`;

    return `
        <svg viewBox="0 0 ${CHART.width} ${CHART.height}" class="trend" role="img"
            aria-label="${escapeHtml(summary)}">
            ${trendGrid()}
            <polyline points="${coordinates.join(" ")}" class="trend__line"/>
            <circle cx="${chartX(points.length - 1, points.length)}" cy="${chartY(last.rating)}" r="5"
                class="trend__end"/>
        </svg>
        <div class="trend__axis">
            <span>${escapeHtml(formatDate(points[0].at))}</span>
            <span>${escapeHtml(formatDate(last.at))}</span>
        </div>
    `;
}
