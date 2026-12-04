declare module "circomlibjs" {
  export interface Poseidon {
    (inputs: bigint[]): Uint8Array;
    F: { toObject(v: Uint8Array): bigint };
  }
  export function buildPoseidon(): Promise<Poseidon>;
}
