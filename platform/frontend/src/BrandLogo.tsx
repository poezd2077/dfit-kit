const logo = new URL('./assets/tip-logo.webp', import.meta.url).href;

export default function BrandLogo() {
  return <img className="brand-logo" src={logo} width={520} height={214} alt="TIP" />;
}
