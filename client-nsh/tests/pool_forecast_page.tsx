import { mount } from "nsh";
import { PoolCard } from "../src/pages/account_cards";
import { goMembers, now } from "./pool_forecast";

mount(() => <PoolCard id={1} name="antb-oc-go" members={goMembers()} width={340} now={now} timezone="Asia/Shanghai" open={() => {}} />);
