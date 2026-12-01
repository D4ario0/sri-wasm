// Kept in step with STAGING_SRI_URL / PROD_SRI_URL in src/sri.rs (a cargo test checks).
export const SRI_URL = Object.freeze({
  staging: Object.freeze({
    recepcion: "https://celcer.sri.gob.ec/comprobantes-electronicos-ws/RecepcionComprobantesOffline",
    autorizacion: "https://celcer.sri.gob.ec/comprobantes-electronicos-ws/AutorizacionComprobantesOffline",
  }),
  prod: Object.freeze({
    recepcion: "https://cel.sri.gob.ec/comprobantes-electronicos-ws/RecepcionComprobantesOffline",
    autorizacion: "https://cel.sri.gob.ec/comprobantes-electronicos-ws/AutorizacionComprobantesOffline",
  }),
});
