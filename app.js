const inputFolder = document.getElementById('inputFolder');
const outputFolder = document.getElementById('outputFolder');
const bundleVersion = document.getElementById('bundleVersion');
const clearOutputs = document.getElementById('clearOutputs');
const logOutput = document.getElementById('logOutput');
const jobState = document.getElementById('jobState');
const headerOutput = document.getElementById('headerOutput');
const folderStatus = document.getElementById('folderStatus');
const progressStatus = document.getElementById('progressStatus');
const progressBar = document.getElementById('progressBar');
const buttons = [
  document.getElementById('stripButton'),
  document.getElementById('decryptButton'),
  document.getElementById('runAllButton'),
  document.getElementById('browseInputButton'),
  document.getElementById('browseOutputButton'),
  bundleVersion
];
let activeJob = null;
let pollTimer = null;
let logOffset = 0;

function setBusy(busy) {
  buttons.forEach(button => button.disabled = busy);
}
function setJobState(state) {
  jobState.textContent = state === 'running' ? 'Running' : state === 'done' ? 'Complete' : state === 'error' ? 'Error' : 'Idle';
  jobState.className = `state ${state}`;
}
function showProgress(progress) {
  if (!progress) {
    progressStatus.textContent = 'Progress unavailable.';
    return;
  }
  if (progress.phase === 'Complete') {
    progressBar.max = 1;
    progressBar.value = 1;
    progressStatus.textContent = 'Complete.';
    return;
  }
  const { phase, completed, total, skipped, current } = progress;
  if (total > 0) {
    progressBar.max = total;
    progressBar.value = Math.min(completed, total);
  } else {
    progressBar.removeAttribute('value');
  }
  const counts = `${completed}/${total} files`;
  const cached = skipped ? `; ${skipped} skipped/cached` : '';
  const file = current ? ` — ${current}` : '';
  progressStatus.textContent = `${phase}: ${counts}${cached}${file}`;
}
async function api(path, options) {
  const response = await fetch(path, options);
  const text = await response.text();
  let data;
  try { data = text ? JSON.parse(text) : {}; }
  catch { data = { error: text || 'Invalid server response' }; }
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}
async function refreshStatus() {
  try {
    const status = await api('/api/status');
    inputFolder.value ||= status.defaultInput;
    outputFolder.value ||= status.defaultOutput;
    document.getElementById('rawCount').textContent = status.counts.raw;
    document.getElementById('normalCount').textContent = status.counts.normal;
    document.getElementById('bmsCount').textContent = status.counts.bms;
    document.getElementById('outputCount').textContent = status.counts.output;
    document.getElementById('failedCount').textContent = status.counts.failed;
    if (status.sample) headerOutput.textContent = status.sample;
  } catch (error) {
    headerOutput.textContent = `Status error: ${error.message}`;
  }
}
async function browseForFolder(kind) {
  const field = kind === 'input' ? inputFolder : outputFolder;
  const button = document.getElementById(kind === 'input' ? 'browseInputButton' : 'browseOutputButton');
  button.disabled = true;
  folderStatus.textContent = 'Choose a folder in the dialog...';
  try {
    const result = await api('/api/browse-folder', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind, currentPath: field.value })
    });
    if (result.path) field.value = result.path;
    folderStatus.textContent = result.path ? '' : 'Folder selection cancelled.';
  } catch (error) {
    folderStatus.textContent = `Could not open folder picker: ${error.message}`;
  } finally {
    button.disabled = false;
  }
}
async function startJob(action) {
  if (activeJob) return;
  setBusy(true);
  setJobState('running');
  logOffset = 0;
  logOutput.textContent = 'Starting job...\n';
  try {
    const job = await api('/api/jobs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action,
        version: bundleVersion.value,
        inputFolder: inputFolder.value,
        outputFolder: outputFolder.value,
        clearOutputs: clearOutputs.checked
      })
    });
    activeJob = job.id;
    pollJob();
  } catch (error) {
    setBusy(false);
    setJobState('error');
    logOutput.textContent += `Error: ${error.message}\n`;
  }
}
async function pollJob() {
  if (!activeJob) return;
  try {
    const job = await api(`/api/jobs/${activeJob}?offset=${logOffset}`);
    if (job.output) logOutput.textContent += job.output;
    logOffset = job.logOffset;
    logOutput.scrollTop = logOutput.scrollHeight;
    showProgress(job.progress);
    if (job.status === 'running') {
      pollTimer = setTimeout(pollJob, 500);
      return;
    }
    clearTimeout(pollTimer);
    activeJob = null;
    setBusy(false);
    setJobState(job.status);
    await refreshStatus();
  } catch (error) {
    activeJob = null;
    setBusy(false);
    setJobState('error');
    logOutput.textContent += `Status error: ${error.message}\n`;
  }
}
document.getElementById('stripButton').addEventListener('click', () => startJob('strip'));
document.getElementById('decryptButton').addEventListener('click', () => startJob('decrypt'));
document.getElementById('runAllButton').addEventListener('click', () => startJob('all'));
document.getElementById('refreshButton').addEventListener('click', refreshStatus);
document.getElementById('browseInputButton').addEventListener('click', () => browseForFolder('input'));
document.getElementById('browseOutputButton').addEventListener('click', () => browseForFolder('output'));
document.getElementById('downloadLogButton').addEventListener('click', () => {
  const blob = new Blob([logOutput.textContent], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `assetbundle-run-${new Date().toISOString().replace(/[:.]/g, '-')}.log`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
refreshStatus();
