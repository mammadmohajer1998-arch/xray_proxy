/* Modular v86 Frontend Helpers (served with gzip + ETag) */
(function(){
  'use strict';
  window.XrayV86 = {
    renderSparklineSvg: function(points){
      const vals = (points || []).map(p => Number(p && p.ping_ms)).filter(v => Number.isFinite(v) && v > 0);
      if(!vals.length){
        return '<svg class="v86-spark-svg" viewBox="0 0 190 36"><line x1="2" y1="18" x2="188" y2="18" stroke="#334155" stroke-dasharray="3 3" stroke-width="1.2"/></svg>';
      }
      const mn = Math.min(...vals), mx = Math.max(...vals);
      const span = Math.max(10, mx - mn);
      const step = vals.length > 1 ? (184 / (vals.length - 1)) : 0;
      const pts = vals.map((v, i) => {
        const x = 3 + (i * step);
        const y = 31 - (((v - mn) / span) * 26);
        return x.toFixed(1) + ',' + y.toFixed(1);
      }).join(' ');
      const lastV = vals[vals.length - 1];
      const stroke = lastV <= 220 ? '#22c55e' : (lastV <= 550 ? '#f59e0b' : '#ef4444');
      return '<svg class="v86-spark-svg" viewBox="0 0 190 36">'
        + '<polyline fill="none" stroke="' + stroke + '" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" points="' + pts + '"/>'
        + '</svg>';
    }
  };
})();
