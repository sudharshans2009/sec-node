export function viewReport() {
  return "Quarterly report";
}

export function createReport(title) {
  return `Created report: ${title}`;
}

export function deleteReport(title) {
  return `Deleted report: ${title}`;
}

export default { viewReport, createReport, deleteReport };
