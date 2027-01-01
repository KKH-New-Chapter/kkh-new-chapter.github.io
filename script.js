const menu = document.querySelector('.menu-button');
const nav = document.getElementById('nav-links');
menu.addEventListener('click', () => {
  const open = nav.classList.toggle('open');
  menu.setAttribute('aria-expanded', String(open));
});
nav.querySelectorAll('a').forEach(link => link.addEventListener('click', () => {
  nav.classList.remove('open');
  menu.setAttribute('aria-expanded', 'false');
}));
const dialog = document.getElementById('lightbox');
const lightboxImage = document.getElementById('lightbox-image');
const caption = document.getElementById('lightbox-caption');
document.querySelectorAll('[data-image]').forEach(button => button.addEventListener('click', () => {
  lightboxImage.src = button.dataset.image;
  lightboxImage.alt = button.querySelector('img').alt;
  caption.textContent = button.dataset.caption;
  dialog.showModal();
}));
document.getElementById('close-lightbox').addEventListener('click', () => dialog.close());
dialog.addEventListener('click', event => {if (event.target === dialog) dialog.close();});

// Assemble a public GitHub issue draft. The player reviews and submits it themselves.
const supportReport = document.getElementById('support-report-form');
if (supportReport) {
  supportReport.addEventListener('submit', event => {
    const value = id => document.getElementById(id).value.trim();
    const summary = value('report-title');
    const description = value('report-details');
    if (!summary || !description) {
      event.preventDefault();
      const invalid = document.getElementById(!summary ? 'report-title' : 'report-details');
      invalid.value = '';
      invalid.reportValidity();
      return;
    }
    const category = value('report-category');
    const tag = category === 'Other support' || category === 'Installation or update' || category === 'Save or progress' ? 'Support' : 'Bug';
    document.getElementById('report-issue-title').value = '[' + tag + '] ' + summary;
    document.getElementById('report-issue-body').value = [
      '## Problem',
      description,
      '',
      '## Environment',
      '- Platform: ' + value('report-platform'),
      '- Version: ' + value('report-version'),
      '- Device: ' + (value('report-device') || 'Not provided'),
      '- Category: ' + category,
      '',
      '## Steps to reproduce',
      value('report-steps') || 'Not provided',
      '',
      '## Screenshots or additional information',
      'Attach screenshots here if available. Remove any personal information first.'
    ].join('\n');
  });
}

// Match the game's New Year seasonal artwork using the player's local calendar.
function refreshDownloadIcons(){
  const now=new Date(),month=now.getMonth()+1,day=now.getDate();
  const festive=(month===12&&day===31)||(month===1&&day===1);
  const src=festive?'new-year-app-icon.png':'classic-app-icon.png';
  document.querySelectorAll('#downloads .download-app-icon').forEach(icon=>{
    if(icon.getAttribute('src')!==src)icon.setAttribute('src',src);
  });
  document.querySelectorAll("#downloads [data-seasonal-download]").forEach(link=>{
    link.href=festive?link.dataset.newYear:link.dataset.classic;
  });
}
refreshDownloadIcons();
setInterval(refreshDownloadIcons,60000);
