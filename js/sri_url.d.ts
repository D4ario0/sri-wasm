/** SRI web service URLs: `staging` is pruebas (celcer), `prod` is producción (cel). POST to these bare URLs, not `?wsdl`. */
export declare const SRI_URL: {
  readonly staging: {
    readonly recepcion: "https://celcer.sri.gob.ec/comprobantes-electronicos-ws/RecepcionComprobantesOffline";
    readonly autorizacion: "https://celcer.sri.gob.ec/comprobantes-electronicos-ws/AutorizacionComprobantesOffline";
  };
  readonly prod: {
    readonly recepcion: "https://cel.sri.gob.ec/comprobantes-electronicos-ws/RecepcionComprobantesOffline";
    readonly autorizacion: "https://cel.sri.gob.ec/comprobantes-electronicos-ws/AutorizacionComprobantesOffline";
  };
};
