import Sidebar from "./Sidebar";

export default function Layout({ children }) {
  return (
    <div className="flex min-h-screen bg-grid-pattern bg-[size:40px_40px]">
      <Sidebar />
      <main className="flex-1 p-8 max-w-[1400px] mx-auto w-full">{children}</main>
    </div>
  );
}
