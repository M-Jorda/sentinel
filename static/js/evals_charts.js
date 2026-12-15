// Draws the benchmark charts. The data comes from a <script type="application/json"> block
// written by Django's json_script (so it is parsed, never evaluated as code).
(function () {
  "use strict";

  // Colour-blind-friendly palette (Okabe-Ito).
  var COLORS = ["#0072b2", "#e69f00", "#009e73", "#cc79a7", "#56b4e9", "#d55e00"];

  var dataElement = document.getElementById("charts-data");
  var container = document.getElementById("charts");
  if (!dataElement || !container || typeof Chart === "undefined") {
    return;
  }
  var charts = JSON.parse(dataElement.textContent);

  charts.forEach(function (spec) {
    var card = document.createElement("div");
    card.className = "chart-card";
    var canvas = document.createElement("canvas");
    canvas.id = "chart-" + spec.id;
    card.appendChild(canvas);
    container.appendChild(card);

    var yScale = { beginAtZero: true };
    if (spec.max !== undefined) {
      yScale.max = spec.max;
    }

    new Chart(canvas, {
      type: "bar",
      data: {
        labels: spec.labels, // one group of bars per run (model)
        datasets: spec.datasets.map(function (dataset, index) {
          return {
            label: dataset.label,
            data: dataset.data, // null = no value: Chart.js leaves a gap
            backgroundColor: COLORS[index % COLORS.length],
          };
        }),
      },
      options: {
        responsive: true,
        plugins: { title: { display: true, text: spec.title } },
        scales: { y: yScale },
      },
    });
  });
})();
