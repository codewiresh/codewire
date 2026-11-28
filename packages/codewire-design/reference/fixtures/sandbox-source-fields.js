function moveSandboxManageLink(link, heading, label) {
  link.className = "cw-button cw-button--outline cw-button--small cw-button--pill cw-sandbox-manage-link";
  link.textContent = label;
  link.setAttribute("href", link.getAttribute("href").split("?")[0]);
  link.removeAttribute("data-create-draft-setup");
  link.target = "_blank";
  link.rel = "noopener";
  link.setAttribute("aria-description", "Opens in a new tab");
  heading.parentElement.append(link);
}

function arrangeSandboxSourceFields(fields, prefix) {
  const credentialLabel = fields.querySelector(`label[for="${prefix}-credential-profile"]`);
  const credentialHeading = fields.querySelector(`#${prefix}-credentials-title`);
  const credentialNav = credentialHeading.closest("section").querySelector("nav");
  credentialLabel.textContent = "Profile";
  credentialLabel.classList.add("cw-sr-only");
  credentialHeading.textContent = "Credentials";
  fields.querySelector(`#${prefix}-credentials-help`).textContent =
    "This Sandbox accesses all provider credentials in the selected profile through the credential proxy.";
  moveSandboxManageLink(credentialNav.querySelector("a"), credentialHeading, "Manage credentials");
  credentialNav.remove();

  const projectField = fields.querySelector('[name="secret_project"]').closest(".cw-field");
  const secretsHeading = fields.querySelector(`#${prefix}-secrets-title`);
  projectField.querySelector("label").classList.add("cw-sr-only");
  moveSandboxManageLink(projectField.querySelector(".cw-source-manage"), secretsHeading, "Manage secrets");
  const secretChoices = projectField.previousElementSibling;
  secretChoices.classList.replace("cw-source-choices", "cw-sandbox-secret-choices");
  for (const choice of secretChoices.querySelectorAll("li")) {
    const label = choice.querySelector("label");
    label.classList.replace("cw-source-choice", "cw-sandbox-secret-choice");
    const text = label.querySelector("span");
    text.textContent = `Include ${text.textContent.toLowerCase()}`;
    choice.replaceChildren(label);
  }
  projectField.after(secretChoices);

  const credentials = credentialHeading.closest("section");
  const secrets = secretsHeading.closest("section");
  for (const heading of [credentialHeading, secretsHeading]) {
    heading.classList.add("cw-sandbox-section-title");
    heading.closest("section").classList.replace("cw-create-panel", "cw-sandbox-section");
  }
  return { credentials, secrets };
}
